//! v2 store filesystem layer.
//!
//! Splits responsibility cleanly:
//! - [`StoreV2Paths`] — pure path computations (no I/O).
//! - [`Store`] — I/O entry points: object extraction and link-entry
//!   population (independent clone/reflink/copy from objects + sibling symlinks
//!   + atomic rename + sidecar write).
//!
//! The install command uses this writer by default. The retained v1 writer
//! is reached only through the explicit `LPM_STORE_VERSION=v1` rollback.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::integrity::{HashAlgorithm, Integrity};
use lpm_common::{LpmError, LpmRoot};
use sha2::{Digest, Sha256};

type PostStageHook<'a> = &'a mut dyn FnMut(&Path, &Path) -> Result<bool, LpmError>;

enum ExistingBuildEntryReadLock {
    Held(lpm_common::SingleFileSharedLockHandle),
    Absent,
    ReadOnlyFilesystem,
}

use super::finalize_permits::v2_finalize_limiter;
use super::fs_util::{
    copy_dir_recursively, create_dir_symlink, create_tmp_dir_locked, ensure_store_tier_dir_locked,
    ensure_store_tier_dir_locked_once, harden_store_tier_once_if_present,
    invalidate_hardened_store_tier, materialize_into_with_integrity, tmp_sibling,
};
use super::integrity::MetadataBasis;
pub use super::integrity::{
    ENV_TRUST_RESTORED_STORE, ENV_V2_OBJECT_INTEGRITY, FreshObjectIntegrity, ObjectIntegrityPolicy,
    ReusableObjectCheckTimings, VerifiedObjectIntegrity, trust_restored_store_enabled,
    trust_restored_store_from_env,
};
use super::integrity::{
    ObjectValidationHints, TreeSnapshot, VerifiedObjectDetails,
    build_clone_preserved_link_snapshot, build_link_tree_snapshot_with_fine_ctime,
    build_tree_snapshot_with_layout_content, current_tree_content_matches_snapshot,
    drop_link_snapshot_guard, finish_object_rename_after_collision, harden_tier_of,
    has_local_source_sentinel, is_complete_object_dir, object_dir_is_reusable_or_remove,
    object_integrity_for_link, object_integrity_or_remove, object_integrity_policy_from_env,
    object_integrity_with_flags_or_remove_with_timings, parent_is_real_dir,
    read_link_tree_snapshot, read_object_integrity, read_object_source_sri,
    read_object_tree_snapshot, read_shallow_package_guard,
    read_shallow_package_guard_with_pkg_json_meta, read_tree_snapshot,
    refresh_link_snapshot_shallow_guard_best_effort,
    refresh_link_snapshot_shallow_guard_with_guard_best_effort, remove_unusable_object_dir,
    source_object_integrity, source_policy_uses_source_integrity,
    write_link_tree_snapshot_best_effort, write_object_integrity_for_policy,
    write_object_integrity_for_policy_with_tree,
    write_object_integrity_for_policy_with_tree_unpublished,
    write_tree_snapshot_with_layout_content,
};
#[cfg(any(debug_assertions, test))]
pub use super::integrity::{
    TrustRestoredStoreOverrideGuard, override_trust_restored_store_for_test,
};
use super::local_source::{
    LocalSourceFingerprint, compute_local_source_fingerprint, local_source_snapshot_matches,
    populate_local_source_object_into, replace_local_source_object,
    stored_local_source_fingerprint, stored_local_source_fingerprint_matches,
    write_local_source_fingerprint,
};
use super::object_record::{
    ObjectRecord, RecordFileIdentity, has_object_record, object_record_path, read_object_record,
    remove_object_record_best_effort, replace_object_record, replace_object_record_prepared,
    replace_object_record_with_identity, resolve_adopted_link_pkg_dir,
    settle_object_record_after_publish_prepared, strip_object_metadata_names,
    write_object_record_before_publish,
};
use super::tree_hash::{
    ClonePreservedDigests, ObjectTreeStats, StreamedTreeBuilder, TreeContentSchema,
    TreeIntegrities, TreeMetadataDigests, compute_object_tree_integrities,
    compute_object_tree_integrities_for_schema, compute_tree_clone_check,
    compute_tree_metadata_integrities, compute_tree_metadata_integrities_with_stats,
    compute_tree_metadata_integrity, extracted_tree_integrities_with_source_content_and_blake3,
};
use crate::extraction::{HashingReader, SizeLimitedReader, StreamingIntegrityReader};
use crate::v2::graph_key::GraphKey;
use crate::v2::link_meta::{
    LINK_META_FILENAME, LinkMeta, LinkMetaDep, LinkMetaPlatform, validate_name_for_path_join,
};
use crate::v3::{
    FileCas, FileCasReuseTimings, FileCasValidationBatch, PreparedSourceRecord, SourceReuseStatus,
};
use crate::{SecurityAnalysisPolicy, StageTimings, StoreVersion};

/// v2 layout version segment under `~/.lpm/store/`. Bumped whenever
/// the on-disk shape changes; lpm reading a higher-numbered store
/// MUST refuse rather than silently misinterpret.
const STORE_V2_VERSION: &str = "v2";
const STORE_V3_VERSION: &str = "v3";

/// Subdirectory holding the content-addressable object dirs.
const OBJECTS_DIR: &str = "objects";

const INTEGRITY_MARKER_SIZE_CAP_BYTES: u64 = 1024;

/// Subdirectory holding per-graph-key link entries.
const LINKS_DIR: &str = "links";

/// Subdirectory holding cached project-compatibility islands, keyed by the
/// content hash of the island's entry set. A framework-toolchain island
/// (Next/Turbopack + transitive closure) is built here once and then
/// `clonefile`d into each project's `node_modules/.lpm/compat`, so a warm
/// install reproduces the island in a single recursive syscall instead of
/// re-copying every package.
const COMPAT_DIR: &str = "compat";

/// Subdirectory holding lifecycle-build artifacts keyed by their complete
/// execution inputs.
const BUILDS_DIR: &str = "builds";

enum FileCasSourceFinish {
    Ready {
        integrity: Option<VerifiedObjectIntegrity>,
        verified_coordinate_persisted: bool,
    },
    Unusable,
}

struct FileCasFinishContext<'a> {
    prepared: Option<&'a PreparedSourceRecord>,
    reuse_timings: Option<&'a mut ReusableObjectCheckTimings>,
    validation_batch: Option<&'a ReusableObjectValidationBatch>,
    holds_adopt_write_lock: bool,
}

/// Bytes read from a tarball file at a time. A larger buffer than the
/// default 8 KiB cuts read syscalls for multi-megabyte tarballs.
const TARBALL_FILE_READ_BUFFER_BYTES: usize = lpm_extractor::STREAM_INPUT_BUFFER_SIZE;

fn tarball_file_reader(file: std::fs::File) -> std::io::BufReader<std::fs::File> {
    std::io::BufReader::with_capacity(TARBALL_FILE_READ_BUFFER_BYTES, file)
}

/// Whether a downloaded file is too large, compressed or as its gzip
/// trailer declares it decoded, to buffer where the pipelined decoder can
/// take it instead and write its files in parallel.
fn file_takes_pipelined_decoder(reader: &std::io::BufReader<std::fs::File>) -> bool {
    reader
        .get_ref()
        .metadata()
        .is_ok_and(|metadata| metadata.is_file())
        && !lpm_extractor::file_fits_buffered_extraction(reader.get_ref())
}

enum TarballInput<'a> {
    Bytes(&'a [u8]),
    OwnedBytes(Vec<u8>),
    File(std::io::BufReader<std::fs::File>),
    LocalFile {
        reader: &'a mut (dyn StreamingIntegrityReader + Send),
        expected_integrity: Option<&'a str>,
        use_hybrid_buffered: bool,
    },
    Streaming {
        reader: &'a mut dyn StreamingIntegrityReader,
        expected_integrity: Option<&'a str>,
    },
    PipelinedStreaming {
        reader: &'a mut (dyn StreamingIntegrityReader + Send),
        expected_integrity: Option<&'a str>,
        cancel_input: &'a dyn Fn(),
    },
}

struct RemoveStagingOnDrop(PathBuf);

impl Drop for RemoveStagingOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StreamStagingGuard {
    path: PathBuf,
    lock_path: PathBuf,
    lock: Option<lpm_common::SingleFileExclusiveLockHandle>,
}

impl Drop for StreamStagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
        drop(self.lock.take());
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

/// Subdirectory holding per-build-key advisory lock files.
const BUILD_LOCKS_DIR: &str = "build-locks";

/// Subdirectory holding per-graph-entry advisory lock files.
const BUILD_ENTRY_LOCKS_DIR: &str = "build-entry-locks";

const STREAM_STAGING_PREFIX: &str = ".stream.tmp.";
const STREAM_STAGING_LOCKS_DIR: &str = "stream-staging-locks";
const STREAM_STAGING_CLEANUP_LOCK: &str = "cleanup.lock";
const STREAM_STAGING_LOCK_SUFFIX: &str = ".lock";
/// The name [`tmp_sibling`] makes staging directories from.
const STREAM_STAGING_ANCHOR: &str = ".stream";
/// The name abandoned staging is set aside under before its removal.
const STREAM_STAGING_TRASH_ANCHOR: &str = ".stream-trash";

fn is_stream_staging_dir_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| name.starts_with(STREAM_STAGING_PREFIX))
        && crate::v2::fs_util::is_staging_dir_name(name)
}

fn is_stream_staging_trash_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        name.strip_prefix(STREAM_STAGING_TRASH_ANCHOR)
            .is_some_and(|rest| rest.starts_with(".tmp."))
    }) && crate::v2::fs_util::is_staging_dir_name(name)
}

fn stream_staging_lock_path(locks_root: &Path, dir_name: &std::ffi::OsStr) -> PathBuf {
    let mut name = dir_name.to_os_string();
    name.push(STREAM_STAGING_LOCK_SUFFIX);
    locks_root.join(name)
}

/// What a sweep found before taking the cleanup lock: staging directories
/// and staging locks by name, and trash an earlier sweep left.
#[derive(Default)]
struct StreamStagingScan {
    dirs: Vec<std::ffi::OsString>,
    stray_locks: Vec<std::ffi::OsString>,
    trash: Vec<PathBuf>,
}

/// Lists the staging entries a sweep checks. Entries that vanish meanwhile,
/// or can't be listed, are left out.
fn scan_stream_staging(objects_root: &Path, locks_root: &Path) -> StreamStagingScan {
    let mut found = StreamStagingScan::default();
    let entries = |dir: &Path| {
        std::fs::read_dir(dir)
            .map_err(|error| {
                tracing::debug!(
                    "left streamed-object staging in {} for a later sweep: {error}",
                    dir.display()
                );
            })
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
    };
    for entry in entries(objects_root) {
        let name = entry.file_name();
        if is_stream_staging_dir_name(&name) {
            found.dirs.push(name);
        } else if is_stream_staging_trash_name(&name) {
            found.trash.push(entry.path());
        }
    }
    for entry in entries(locks_root) {
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|name| name.strip_suffix(STREAM_STAGING_LOCK_SUFFIX))
            .is_some_and(|dir_name| is_stream_staging_dir_name(std::ffi::OsStr::new(dir_name)))
        {
            found.stray_locks.push(name);
        }
    }
    found
}

/// Removes staging set aside as trash. Another sweep removing the same trash
/// meanwhile is not a failure.
fn remove_stream_staging_trash(trash: &[PathBuf]) {
    for dir in trash {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::debug!(
                "left streamed-object staging trash {} for a later sweep: {error}",
                dir.display()
            ),
        }
    }
}

/// Schema tag folded into [`compat_island_key`] so a change to the island's
/// on-disk layout invalidates every cached island instead of silently
/// reusing a stale shape.
const COMPAT_ISLAND_SCHEMA: &str = "lpm-compat-island-v1";

/// Sentinel file the linker writes last when publishing a cached island.
/// Its presence marks a complete island (an island dir without it crashed
/// mid-build); its mtime is the island's "last used" stamp for LRU prune.
/// Lives in `lpm-store` so both the linker (writer) and `lpm cache prune`
/// (reader) agree on the layout convention.
pub const COMPAT_ISLAND_COMPLETE_FILENAME: &str = ".lpm-island-complete";

/// One package row folded into [`compat_island_key`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompatIslandKeyEntry<'a> {
    pub dir_name: &'a str,
    pub source_sri: &'a str,
    pub content_integrity: &'a str,
}

/// Derive the filesystem-safe content key for a cached compatibility island
/// from its entry set.
///
/// The key is a SHA-256 over the schema tag plus each package's graph-key
/// dir-name, source SRI, and current link-entry content digest in sorted
/// order. The content digest keeps stable-SRI local sources from reusing an
/// island built from older bytes.
pub fn compat_island_key(entries: &[CompatIslandKeyEntry<'_>]) -> String {
    let mut entries = entries.to_vec();
    entries.sort_unstable_by(|left, right| {
        left.dir_name
            .cmp(right.dir_name)
            .then_with(|| left.source_sri.cmp(right.source_sri))
            .then_with(|| left.content_integrity.cmp(right.content_integrity))
    });
    let mut hasher = Sha256::new();
    hasher.update(COMPAT_ISLAND_SCHEMA.as_bytes());
    hasher.update(b"\0");
    for entry in &entries {
        hasher.update(entry.dir_name.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.source_sri.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.content_integrity.as_bytes());
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

/// One row yielded by [`Store::iter_link_entries_for_verify`]: the
/// link directory plus either its parsed sidecar or the read/parse/
/// schema/validation failure encountered. Named so the public
/// signature stays readable.
pub type VerifyLinkEntry = (PathBuf, Result<LinkMeta, LpmError>);

/// `node_modules/` sub-name inside each `links/<graph-key>/` entry.
pub(super) const LINK_NODE_MODULES: &str = "node_modules";

/// Pure path helper for the v2 store layout.
///
/// Holds an immutable handle on the v2 root; every method is a pure
/// path computation (no filesystem access). Useful in tests and in
/// `lpm doctor` / `lpm cache prune` where we want to enumerate
/// expected paths without touching disk.
#[derive(Debug, Clone)]
pub struct StoreV2Paths {
    /// `~/.lpm/store/v2/`
    root: PathBuf,
    /// `~/.lpm/store/v2/objects/` — precomputed to avoid one PathBuf
    /// allocation per `object_dir` call on hot install paths.
    objects_root: PathBuf,
    /// `~/.lpm/store/v2/links/` — precomputed for the same reason.
    links_root: PathBuf,
    /// `~/.lpm/store/v2/compat/` — precomputed for the same reason.
    compat_root: PathBuf,
    /// `~/.lpm/store/v2/builds/` — precomputed for build-cache operations.
    builds_root: PathBuf,
    /// `~/.lpm/store/v2/build-locks/` — precomputed for per-key serialization.
    build_locks_root: PathBuf,
    /// `~/.lpm/store/v2/build-entry-locks/` — precomputed for link-tree mutation.
    build_entry_locks_root: PathBuf,
}

impl StoreV2Paths {
    /// Build the path helper rooted at `<lpm_home>/store/v2/`.
    pub fn from_lpm_root(lpm_root: &LpmRoot) -> Self {
        let root = lpm_root.store_root().join(STORE_V2_VERSION);
        Self::at(root)
    }

    pub fn from_lpm_root_v3(lpm_root: &LpmRoot) -> Self {
        let root = lpm_root.store_root().join(STORE_V3_VERSION);
        Self::at(root)
    }

    /// Build the path helper rooted at `<lpm_home>/store/v2/` or `v3/` matching `version`.
    pub fn from_lpm_root_for_version(lpm_root: &LpmRoot, version: StoreVersion) -> Self {
        match version {
            StoreVersion::V3 => Self::from_lpm_root_v3(lpm_root),
            StoreVersion::V1 | StoreVersion::V2 => Self::from_lpm_root(lpm_root),
        }
    }

    /// Store version represented by this path layout (`V3` when rooted at `.../v3`, else `V2`).
    #[inline]
    pub fn store_version(&self) -> StoreVersion {
        if self.root.file_name().and_then(|n| n.to_str()) == Some(STORE_V3_VERSION) {
            StoreVersion::V3
        } else {
            StoreVersion::V2
        }
    }

    /// Build the path helper at an arbitrary base (test seam).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let objects_root = root.join(OBJECTS_DIR);
        let links_root = root.join(LINKS_DIR);
        let compat_root = root.join(COMPAT_DIR);
        let builds_root = root.join(BUILDS_DIR);
        let build_locks_root = root.join(BUILD_LOCKS_DIR);
        let build_entry_locks_root = root.join(BUILD_ENTRY_LOCKS_DIR);
        Self {
            root,
            objects_root,
            links_root,
            compat_root,
            builds_root,
            build_locks_root,
            build_entry_locks_root,
        }
    }

    /// `~/.lpm/store/v2/`
    ///
    /// `#[inline]` on these small accessors so cross-crate hot-path
    /// callers (linker, install pipeline) skip the call indirection
    /// even without LTO.
    #[inline]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `~/.lpm/store/v2/objects/`
    #[inline]
    pub fn objects_root(&self) -> PathBuf {
        self.objects_root.clone()
    }

    /// `~/.lpm/store/v2/links/`
    #[inline]
    pub fn links_root(&self) -> PathBuf {
        self.links_root.clone()
    }

    /// `~/.lpm/store/v2/compat/` — root of the cached compatibility islands.
    #[inline]
    pub fn compat_root(&self) -> &Path {
        &self.compat_root
    }

    /// `~/.lpm/store/v2/builds/` — root of lifecycle-build artifacts.
    #[inline]
    pub fn builds_root(&self) -> &Path {
        &self.builds_root
    }

    /// Return the content-addressed directory for a lifecycle-build key.
    #[inline]
    pub fn build_artifact_dir(&self, key: &crate::v2::BuildCacheKey) -> PathBuf {
        self.builds_root.join(key.as_str())
    }

    /// Advisory lock path serializing work for one lifecycle-build key.
    #[inline]
    pub fn build_lock_path(&self, key: &crate::v2::BuildCacheKey) -> PathBuf {
        self.build_lock_path_for_key(key.as_str())
    }

    /// Advisory lock path for a validated hexadecimal build-key string.
    #[inline]
    pub fn build_lock_path_for_key(&self, key: &str) -> PathBuf {
        self.build_locks_root.join(format!("{key}.lock"))
    }

    /// `~/.lpm/store/v2/build-locks/` — per-key advisory locks.
    #[inline]
    pub fn build_locks_root(&self) -> &Path {
        &self.build_locks_root
    }

    /// Advisory lock path serializing mutation of one v2 graph entry.
    #[inline]
    pub fn build_entry_lock_path(&self, graph_key_digest: &str) -> Result<PathBuf, LpmError> {
        if !crate::v2::link_meta::is_lower_hex_digest(graph_key_digest) {
            return Err(LpmError::Store(
                "invalid graph-key digest for build-entry lock".into(),
            ));
        }
        Ok(self
            .build_entry_locks_root
            .join(format!("{graph_key_digest}.lock")))
    }

    /// Advisory lock path serializing cross-process direct-rename adoption of
    /// one v2 object SRI so two processes can never clobber `object.json`.
    pub fn object_adopt_lock_path(&self, sri: &str) -> Result<PathBuf, LpmError> {
        Ok(self
            .build_entry_locks_root
            .join(format!("adopt-{}.lock", sri_to_segment(sri)?)))
    }

    /// `~/.lpm/store/v2/build-entry-locks/` — per-graph-entry advisory locks.
    #[inline]
    pub fn build_entry_locks_root(&self) -> &Path {
        &self.build_entry_locks_root
    }

    /// `~/.lpm/store/v2/compat/<island-key>/` — the cached island for a
    /// given entry-set content key. `key` is a hex digest the caller
    /// derives from the island's entry set, so the path is filesystem-safe.
    #[inline]
    pub fn compat_island_dir(&self, key: &str) -> PathBuf {
        self.compat_root.join(key)
    }

    /// `~/.lpm/store/v2/objects/<algo>-<hex>/` for a given SRI.
    ///
    /// Returns [`LpmError::InvalidIntegrity`] if `sri` doesn't parse
    /// as a canonical SRI string.
    #[inline]
    pub fn object_dir(&self, sri: &str) -> Result<PathBuf, LpmError> {
        Ok(self.objects_root.join(sri_to_segment(sri)?))
    }

    /// Resolve the on-disk package directory for `sri`: `objects/<sri>/` when
    /// present, otherwise the adopted `links/<graph-key>/node_modules/<pkg>/`
    /// recorded in `ObjectRecord` on non-reflink Linux volumes (`ext4`), or the
    /// canonical `objects/<sri>/` path if neither exists.
    pub fn resolved_object_dir(&self, sri: &str) -> Result<PathBuf, LpmError> {
        self.with_resolved_object_dir(sri, Path::to_path_buf)
    }

    /// Run `f` with the resolved on-disk package directory for `sri` while
    /// holding the in-process object-move read lock, eliminating TOCTOU windows
    /// when a concurrent task adopts `objects/<sri>` into `links/`.
    pub fn with_resolved_object_dir<T>(
        &self,
        sri: &str,
        f: impl FnOnce(&Path) -> T,
    ) -> Result<T, LpmError> {
        let canonical = self.object_dir(sri)?;
        let _move_read_guard = global_object_move_lock(self.root(), sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if super::integrity::is_real_directory(&canonical) {
            return Ok(f(&canonical));
        }
        if let Some(record) = read_object_record(&canonical)
            && record.source_sri == sri
            && let Some(adopted) = resolve_adopted_link_pkg_dir(self.root(), &record)
        {
            return Ok(f(&adopted));
        }
        Ok(f(&canonical))
    }

    /// Cheap existence check covering both `objects/<sri>/` and an adopted
    /// `links/<graph-key>/node_modules/<pkg>/` entry.
    pub fn has_object_or_adopted(&self, sri: &str) -> bool {
        let Ok(canonical) = self.object_dir(sri) else {
            return false;
        };
        let _move_read_guard = global_object_move_lock(self.root(), sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if super::integrity::is_real_directory(&canonical) {
            return true;
        }
        read_object_record(&canonical).is_some_and(|record| {
            record.source_sri == sri && resolve_adopted_link_pkg_dir(self.root(), &record).is_some()
        })
    }

    /// Lock-free read-only existence + identity probe covering `objects/<sri>/`
    /// and adopted link directories. Used by hot replay/admit probes without
    /// contending on global object-move locks.
    pub fn has_object_or_adopted_for_package(&self, sri: &str, name: &str, version: &str) -> bool {
        let Ok(canonical) = self.object_dir(sri) else {
            return false;
        };
        let canonical_exists = super::integrity::is_real_directory(&canonical);
        if let Some(record) = read_object_record(&canonical)
            && record.source_sri == sri
        {
            let target_dir = if canonical_exists {
                Some(canonical)
            } else {
                resolve_adopted_link_pkg_dir(self.root(), &record)
            };
            let Some(target_dir) = target_dir else {
                return false;
            };
            if record.matches_requested_identity(name, version) {
                return true;
            }
            if record.verified_for.is_empty()
                && (record.manifest_name.is_none() || record.manifest_version.is_none())
            {
                let (disk_name, disk_version) = read_manifest_identity_from_dir(&target_dir);
                return super::object_record::identity_matches_requested(
                    record.manifest_name.as_deref().or(disk_name.as_deref()),
                    record
                        .manifest_version
                        .as_deref()
                        .or(disk_version.as_deref()),
                    &record.verified_for,
                    name,
                    version,
                );
            }
            return false;
        }
        if canonical_exists {
            let sidecar_verified_for =
                super::object_record::read_verified_for_sidecar(&canonical, sri);
            if !sidecar_verified_for.is_empty() {
                return super::object_record::identity_matches_requested(
                    None,
                    None,
                    &sidecar_verified_for,
                    name,
                    version,
                );
            }
            let (disk_name, disk_version) = read_manifest_identity_from_dir(&canonical);
            return disk_name.as_deref() == Some(name) && disk_version.as_deref() == Some(version);
        }
        false
    }

    /// Path that the sidecar would record for `sri` — the same as
    /// [`Self::object_dir`] but expressed relative to [`Self::root`]
    /// so the on-disk form is `$LPM_HOME`-portable.
    pub fn relative_object_path(&self, sri: &str) -> Result<String, LpmError> {
        Ok(format!("{OBJECTS_DIR}/{}", sri_to_segment(sri)?))
    }

    /// `~/.lpm/store/v2/links/<graph-key>/` for a given key.
    #[inline]
    pub fn link_dir(&self, key: &GraphKey) -> PathBuf {
        self.links_root.join(key.dir_name())
    }

    /// `~/.lpm/store/v2/links/<graph-key>/node_modules/`.
    ///
    /// Pre-sized single-allocation build. The naïve `self.link_dir(key)
    /// .join(LINK_NODE_MODULES)` chain allocates two intermediate
    /// `PathBuf`s; this builds one buffer of the known total length.
    pub fn link_node_modules_dir(&self, key: &GraphKey) -> PathBuf {
        let dir_name = key.dir_name();
        let cap =
            self.links_root.as_os_str().len() + 1 + dir_name.len() + 1 + LINK_NODE_MODULES.len();
        let mut p = PathBuf::with_capacity(cap);
        p.push(&self.links_root);
        p.push(dir_name);
        p.push(LINK_NODE_MODULES);
        p
    }

    /// `~/.lpm/store/v2/links/<graph-key>/node_modules/<pkg>/` —
    /// where the canonical bytes for THIS link entry live. Sibling deps
    /// live alongside as symlinks.
    ///
    /// Pre-sized single-allocation build (see
    /// [`Self::link_node_modules_dir`]). The chained `.join()` shape
    /// allocates three intermediate `PathBuf`s per call.
    pub fn link_package_dir(&self, key: &GraphKey) -> PathBuf {
        let dir_name = key.dir_name();
        let pkg_name = key.name();
        let cap = self.links_root.as_os_str().len()
            + 1
            + dir_name.len()
            + 1
            + LINK_NODE_MODULES.len()
            + 1
            + pkg_name.len();
        let mut p = PathBuf::with_capacity(cap);
        p.push(&self.links_root);
        p.push(dir_name);
        p.push(LINK_NODE_MODULES);
        p.push(pkg_name);
        p
    }
}

/// Convert an SRI integrity string into a filesystem-safe segment
/// (`<algo>-<hex>`). Hex (vs base64) keeps the segment safe on every
/// platform — no `/`, `+`, or `=` characters.
///
/// Single-allocation build via `String::with_capacity` + direct byte
/// writes, avoiding the intermediate `hex::encode` String a naïve
/// `format!` would produce.
pub(crate) fn sri_to_segment(sri: &str) -> Result<String, LpmError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut raw = [0u8; 64];
    let (algorithm, hash_bytes): (HashAlgorithm, &[u8]) =
        if let Some((algorithm, len)) = Integrity::decode_into(sri, &mut raw) {
            (algorithm, &raw[..len])
        } else {
            let parsed = Integrity::parse(sri)?;
            let len = parsed.hash.len();
            if len > raw.len() {
                return Err(LpmError::InvalidIntegrity(format!(
                    "integrity digest length {len} exceeds maximum supported size"
                )));
            }
            raw[..len].copy_from_slice(&parsed.hash);
            (parsed.algorithm, &raw[..len])
        };
    let algo = algorithm.as_str();
    let mut result = String::with_capacity(algo.len() + 1 + hash_bytes.len() * 2);
    result.push_str(algo);
    result.push('-');
    for &byte in hash_bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(result)
}

/// Target link entry specification for fused cold extraction: lets a
/// freshly downloaded scriptless Source-policy tarball extract directly into
/// `links/<graph-key>.tmp.../node_modules/<pkg>` without staging through
/// `objects/<sri>/` or writing `<sri>.json` twice.
#[derive(Clone)]
pub struct FusedLinkSpec {
    pub graph_key: Arc<GraphKey>,
    pub deps: Vec<DepLink>,
    pub platform: Arc<LinkMetaPlatform>,
}

/// Outcome of [`Store::extract_and_populate_link_from_owned_bytes_timed`] or
/// [`Store::extract_and_populate_link_from_file_timed`]. When `link_entry` is
/// `Some`, both the adopted object record and `links/<graph-key>/` were
/// published atomically in a single fused pass; when `None`, the caller falls
/// through to normal `populate_link_entry_with_fresh_object`.
pub struct FusedExtractResult {
    pub object: ExtractedObject,
    pub link_entry: Option<LinkEntry>,
    pub source_sri: String,
    pub stage_timings: StageTimings,
    pub integrity_ms: u128,
}

/// Sibling symlink target known at populate time.
#[derive(Debug, Clone)]
pub struct LinkEntryRequest {
    /// Canonical name of the package being materialized at
    /// `links/<graph-key>/node_modules/<name>/`. Always equals
    /// `graph_key.name()` — kept on the request struct for explicit
    /// readability at call sites.
    pub graph_key: Arc<GraphKey>,
    /// SRI integrity string of the source tarball. Same value the
    /// install pipeline carries from the registry response.
    pub source_sri: String,
    /// Path to the already-extracted object directory at
    /// `objects/<sri>/`. Caller is responsible for ensuring the object
    /// exists (typically via [`Store::extract_object`]).
    pub object_dir: PathBuf,
    /// Sibling-dep targets to materialize as symlinks alongside the
    /// package. Each tuple is
    /// `(local_name, target_graph_key, target_name, target_version)`.
    /// Order is irrelevant; symlinks are created independently.
    pub deps: Vec<DepLink>,
    /// Platform tuple to record in the sidecar.
    pub platform: Arc<LinkMetaPlatform>,
}

/// Prefer a single swap so readers never see a gap between two renames.
fn replace_entry(staged: &Path, target: &Path) -> std::io::Result<()> {
    if exchange_entries(staged, target) {
        let _ = lpm_common::remove_path_entry(staged);
        return Ok(());
    }
    swap_into_place_by_renames(staged, target, move_entry_aside)
}

fn move_entry_aside(target: &Path, aside: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        // A reader may hold the directory briefly. Retry only the first rename,
        // while the complete old entry is still in place.
        let mut delays = [5, 15, 50, 150].into_iter();
        loop {
            match std::fs::rename(target, aside) {
                Err(error)
                    if matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                    ) =>
                {
                    let Some(ms) = delays.next() else {
                        return Err(std::io::Error::new(
                            error.kind(),
                            format!(
                                "{error}. Check permissions and close any programs using {} before retrying",
                                target.display()
                            ),
                        ));
                    };
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    std::fs::rename(target, aside)
}

fn swap_into_place_by_renames(
    staged: &Path,
    target: &Path,
    move_aside: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let aside = tmp_sibling(target);
    match move_aside(target, &aside) {
        Ok(()) => finish_entry_swap(staged, target, &aside),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            rename_entry_with_retry(staged, target, &[5, 15, 50, 150])
        }
        // Overlay filesystems can refuse a rename out of a lower layer.
        // Other errors, especially sharing violations, must leave the entry intact.
        Err(error) if error.kind() == ErrorKind::CrossesDevices => {
            match lpm_common::remove_path_entry(target) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            rename_entry_with_retry(staged, target, &[5, 15, 50, 150])
        }
        Err(error) => Err(error),
    }
}

fn is_windows_sharing_or_access_denied(#[allow(unused_variables)] error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
        )
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
static WINDOWS_RENAME_RETRY_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Rename `src` to `dst`, retrying transient Windows Defender / Explorer
/// `ERROR_ACCESS_DENIED` or `ERROR_SHARING_VIOLATION` errors only while `dst`
/// does not already exist (so publish collisions fall through immediately).
fn rename_entry_with_retry(
    src: &Path,
    dst: &Path,
    #[allow(unused_variables)] delays_ms: &[u64],
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut delays = delays_ms.iter().copied();
        loop {
            match std::fs::rename(src, dst) {
                Err(error)
                    if is_windows_sharing_or_access_denied(&error)
                        && std::fs::symlink_metadata(dst).is_err() =>
                {
                    let Some(ms) = delays.next() else {
                        return Err(error);
                    };
                    let retries = WINDOWS_RENAME_RETRY_COUNT
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
                    tracing::debug!(
                        target = %dst.display(),
                        delay_ms = ms,
                        total_retries = retries,
                        "virtual store: retrying Windows rename after sharing/access error: {error}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

fn finish_entry_swap(staged: &Path, target: &Path, aside: &Path) -> std::io::Result<()> {
    if let Err(error) = rename_entry_with_retry(staged, target, &[5, 15, 50, 150]) {
        if let Err(rollback) = rename_entry_with_retry(aside, target, &[5, 15, 50, 150, 450]) {
            return Err(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to replace {}: {error}. Failed to restore the previous entry from {}: {rollback}",
                    target.display(),
                    aside.display()
                ),
            ));
        }
        return Err(error);
    }
    let _ = lpm_common::remove_path_entry(aside);
    Ok(())
}

/// Whether the entries `a` and `b` were swapped in one call. `false` where
/// the OS or the filesystem can't, or the call failed.
#[cfg(target_os = "linux")]
fn exchange_entries(a: &Path, b: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let (Ok(a), Ok(b)) = (
        std::ffi::CString::new(a.as_os_str().as_bytes()),
        std::ffi::CString::new(b.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let exchanged = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    exchanged == 0
}

/// Whether the entries `a` and `b` were swapped in one call. `false` where
/// the OS or the filesystem can't, or the call failed.
#[cfg(target_os = "macos")]
fn exchange_entries(a: &Path, b: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let (Ok(a), Ok(b)) = (
        std::ffi::CString::new(a.as_os_str().as_bytes()),
        std::ffi::CString::new(b.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) == 0 }
}

/// No one-call swap here (Windows has none for directories).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn exchange_entries(_a: &Path, _b: &Path) -> bool {
    false
}

/// What populating a store object from a local folder made of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSourcePopulation {
    /// The object's directory.
    pub object_dir: PathBuf,
    /// The [`super::local_source_fingerprint`] of the folder's files as the
    /// object holds them; `None` when this platform can't fingerprint a
    /// folder.
    pub fingerprint: Option<String>,
}

/// A link entry whose package folder is a symlink to `directory`, a local
/// folder linked itself (a `link:` folder or a workspace member's folder):
/// whatever reaches the entry runs the folder itself, which resolves its own
/// dependencies from its own `node_modules`, so the entry has no dependency
/// links.
#[derive(Debug, Clone)]
pub struct LinkedDirectoryEntryRequest {
    pub graph_key: Arc<GraphKey>,
    /// Identity of the folder; its graph key covers the folder's absolute
    /// path, so the entry is the one project's alone.
    pub source_sri: String,
    /// Absolute path of the folder, which may not exist yet.
    pub directory: PathBuf,
    pub platform: Arc<LinkMetaPlatform>,
}

/// Object directory that is complete and has verified object identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusableObject {
    pub path: PathBuf,
    pub object_integrity: VerifiedObjectIntegrity,
    /// Cached `ObjectRecord::readonly_files` captured during validation so
    /// project-local linking avoids a second `<sri>.json` read on warm hits.
    pub readonly_files: bool,
    /// Cached `ObjectRecord::clean_package_root` captured during validation
    /// (cleared conservatively when security-cache backfill is active).
    pub clean_package_root: bool,
    /// Cached `ObjectRecord::no_optional_peers` captured during validation so
    /// hidden-fallback reconciliation can skip reading `package.json`.
    pub no_optional_peers: bool,
    /// Cached `ObjectRecord::no_lifecycle_scripts` captured during validation so
    /// blocked-set capture can skip `package.json` / `binding.gyp` probes on
    /// freshly materialized unpatched CAS packages.
    pub no_lifecycle_scripts: bool,
    /// Cached `ObjectRecord::manifest_name` captured from `package.json` on
    /// cold extraction so warm hits can detect name mismatches without extra I/O.
    pub manifest_name: Option<String>,
    /// Cached `ObjectRecord::manifest_version` captured from `package.json` on
    /// cold extraction so warm hits can verify `(name, version)` binding without
    /// extra I/O.
    pub manifest_version: Option<String>,
    /// Cached `ObjectRecord::verified_for` coordinates verified against this
    /// object's integrity during cold downloads.
    pub verified_for: Vec<String>,
    /// Present ONLY when this in-memory `ReusableObject` was converted from a
    /// canonical `objects/<sri>` `ExtractedObject` whose staging rename was won
    /// by THIS process (`DECISIONS.md` #10). Callers MUST re-verify
    /// `identity.matches_object_dir(&source_dir)` at link time before trusting
    /// cached flags or skipping per-file immutability checks. Never `Some` for
    /// objects validated from a prior run, restored cache, or adopted link dir.
    pub published_record_identity: Option<RecordFileIdentity>,
    /// Expected regular package file count recorded at extraction time.
    pub expected_file_count: Option<u64>,
    /// Expected total unpacked byte length recorded at extraction time.
    pub expected_total_bytes: Option<u64>,
}

impl ReusableObject {
    /// Returns `true` iff this stored object is bound to `(name, version)` via
    /// its recorded `package.json` identity or `verified_for` coordinates.
    pub fn matches_requested_identity(&self, name: &str, version: &str) -> bool {
        super::object_record::identity_matches_requested(
            self.manifest_name.as_deref(),
            self.manifest_version.as_deref(),
            &self.verified_for,
            name,
            version,
        )
    }

    pub fn warm_manifest_identity(&self) -> super::object_record::WarmManifestIdentity {
        super::object_record::WarmManifestIdentity {
            manifest_name: self.manifest_name.clone(),
            manifest_version: self.manifest_version.clone(),
            verified_for: self.verified_for.clone(),
        }
    }
}

type CachedObjectMetaIndex = (
    super::object_meta_index::SidecarFileStamp,
    Arc<super::object_meta_index::ObjectMetaIndex>,
);

#[derive(Clone, Debug)]
enum MetaIndexLoadOutcome {
    Loaded(Arc<super::object_meta_index::ObjectMetaIndex>),
    Absent,
    Bypassed,
}

#[derive(Clone, Debug)]
pub struct ReusableObjectValidationBatch {
    file_cas: Option<FileCasValidationBatch>,
    objects_tier_hardened: Arc<std::sync::atomic::AtomicBool>,
    meta_dir_verified: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    meta_dir_fd: Arc<std::sync::OnceLock<Option<std::os::fd::OwnedFd>>>,
    meta_index: Arc<std::sync::OnceLock<MetaIndexLoadOutcome>>,
    expected_lookups: usize,
}

impl Default for ReusableObjectValidationBatch {
    fn default() -> Self {
        Self {
            file_cas: None,
            objects_tier_hardened: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            meta_dir_verified: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(unix)]
            meta_dir_fd: Arc::new(std::sync::OnceLock::new()),
            meta_index: Arc::new(std::sync::OnceLock::new()),
            expected_lookups: usize::MAX,
        }
    }
}

impl ReusableObjectValidationBatch {
    /// Derives a child batch sharing tier-hardening, directory-fd, and file-CAS
    /// state while applying a call-specific `expected_lookups` index threshold.
    pub fn for_expected_lookups(&self, expected_lookups: usize) -> Self {
        Self {
            file_cas: self.file_cas.clone(),
            objects_tier_hardened: Arc::clone(&self.objects_tier_hardened),
            meta_dir_verified: Arc::clone(&self.meta_dir_verified),
            #[cfg(unix)]
            meta_dir_fd: Arc::clone(&self.meta_dir_fd),
            meta_index: Arc::new(std::sync::OnceLock::new()),
            expected_lookups,
        }
    }

    fn meta_index_outcome(&self, store: &Store) -> &MetaIndexLoadOutcome {
        self.meta_index
            .get_or_init(|| store.load_cached_object_meta_index_for_lookups(self.expected_lookups))
    }

    fn load_meta_index(
        &self,
        store: &Store,
    ) -> Option<&Arc<super::object_meta_index::ObjectMetaIndex>> {
        match self.meta_index_outcome(store) {
            MetaIndexLoadOutcome::Loaded(index) => Some(index),
            MetaIndexLoadOutcome::Absent | MetaIndexLoadOutcome::Bypassed => None,
        }
    }

    fn bypassed_meta_index(&self, store: &Store) -> bool {
        matches!(
            self.meta_index_outcome(store),
            MetaIndexLoadOutcome::Bypassed
        )
    }

    fn lookup_verified_record(
        &self,
        store: &Store,
        object_dir: &Path,
        segment: &str,
    ) -> Option<super::object_record::ObjectRecord> {
        let index = self.load_meta_index(store)?;
        #[cfg(unix)]
        let live_stamp = {
            use std::os::fd::AsRawFd as _;
            let cached = self
                .meta_dir_fd
                .get_or_init(|| super::object_record::open_meta_dir_fd(object_dir));
            match cached.as_ref() {
                Some(fd) => super::object_meta_index::SidecarFileStamp::read_sidecar_at_fd(
                    fd.as_raw_fd(),
                    segment,
                )?,
                None => {
                    let meta_dir = super::object_meta_index::object_meta_dir_for_objects_root(
                        &store.paths.objects_root(),
                    );
                    super::object_meta_index::SidecarFileStamp::read_path_nofollow(
                        &meta_dir.join(format!("{segment}.json")),
                    )?
                }
            }
        };
        #[cfg(not(unix))]
        let live_stamp = {
            let _ = object_dir;
            let meta_dir = super::object_meta_index::object_meta_dir_for_objects_root(
                &store.paths.objects_root(),
            );
            super::object_meta_index::SidecarFileStamp::read_path_nofollow(
                &meta_dir.join(format!("{segment}.json")),
            )?
        };
        index.get_verified(segment, live_stamp)
    }
}

/// Consolidated link-time hints loaded in a single `<sri>.json` read when
/// `WarmObjectHints` were not pre-attached to a `V2Target`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectLinkHints {
    pub readonly_files: bool,
    pub clean_package_root: bool,
    pub no_lifecycle_scripts: bool,
    pub expected_completeness: Option<(u64, u64)>,
}

struct ParsedRootManifestHints {
    name: Option<String>,
    version: Option<String>,
    optional_peer_names: Option<Vec<String>>,
    has_bin: Option<bool>,
}

fn manifest_bytes_may_contain_bin_key(bytes: &[u8]) -> bool {
    let len = bytes.len();
    let mut i = 0;
    while i + 1 < len {
        match bytes[i] {
            b'"' if i + 5 <= len && &bytes[i..i + 5] == b"\"bin\"" => return true,
            b'\\' if bytes[i + 1] == b'u' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse_root_manifest_hints_from_bytes(
    bytes: &[u8],
    no_optional_peers: bool,
) -> ParsedRootManifestHints {
    let may_have_bin = manifest_bytes_may_contain_bin_key(bytes);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ParsedRootManifestHints {
            name: None,
            version: None,
            optional_peer_names: None,
            has_bin: (!may_have_bin).then_some(false),
        };
    };
    let stripped = lpm_common::strip_utf8_bom_str(text);
    if no_optional_peers && !may_have_bin {
        let (name, version) = parse_manifest_identity_from_bytes(bytes);
        return ParsedRootManifestHints {
            name,
            version,
            optional_peer_names: None,
            has_bin: Some(false),
        };
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(stripped) else {
        let (name, version) = parse_manifest_identity_from_bytes(bytes);
        return ParsedRootManifestHints {
            name,
            version,
            optional_peer_names: None,
            has_bin: (!may_have_bin).then_some(false),
        };
    };
    let Some(obj) = value.as_object() else {
        return ParsedRootManifestHints {
            name: None,
            version: None,
            optional_peer_names: None,
            has_bin: Some(false),
        };
    };
    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(|s| super::object_record::clamp_manifest_name(s.to_owned()))
        .filter(|s| !s.is_empty());
    let version = obj
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(|s| super::object_record::clamp_manifest_version(s.to_owned()))
        .filter(|s| !s.is_empty());

    let has_bin = if !may_have_bin {
        Some(false)
    } else {
        let direct_bin = match obj.get("bin") {
            Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
            Some(serde_json::Value::Object(map)) => map.iter().any(|(k, v)| {
                !k.trim().is_empty() && v.as_str().is_some_and(|s| !s.trim().is_empty())
            }),
            _ => false,
        };
        let dirs_bin = obj
            .get("directories")
            .and_then(serde_json::Value::as_object)
            .and_then(|d| d.get("bin"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        Some(direct_bin || dirs_bin)
    };

    let optional_peer_names = if no_optional_peers {
        None
    } else {
        let deps = obj
            .get("dependencies")
            .and_then(serde_json::Value::as_object);
        let opt_deps = obj
            .get("optionalDependencies")
            .and_then(serde_json::Value::as_object);
        let peers = obj
            .get("peerDependencies")
            .and_then(serde_json::Value::as_object);
        let peer_meta = obj
            .get("peerDependenciesMeta")
            .and_then(serde_json::Value::as_object);
        let mut names = Vec::new();
        let mut total_bytes = 0usize;
        let mut overflow = false;
        if let (Some(peers), Some(peer_meta)) = (peers, peer_meta) {
            for (peer_name, peer_val) in peers {
                if !peer_val.is_string() {
                    continue;
                }
                if deps.is_some_and(|m| m.get(peer_name).is_some_and(serde_json::Value::is_string))
                    || opt_deps
                        .is_some_and(|m| m.get(peer_name).is_some_and(serde_json::Value::is_string))
                {
                    continue;
                }
                let is_optional = peer_meta
                    .get(peer_name)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|m| m.get("optional"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if is_optional {
                    let next_total_bytes = total_bytes.saturating_add(peer_name.len());
                    if peer_name.is_empty()
                        || peer_name.len()
                            > super::object_record::MAX_RECORDED_OPTIONAL_PEER_NAME_BYTES
                        || peer_name
                            .bytes()
                            .any(|b| b == 0 || b == b'\n' || b == b'\r')
                        || names.len() >= super::object_record::MAX_RECORDED_OPTIONAL_PEER_ENTRIES
                        || next_total_bytes
                            > super::object_record::MAX_RECORDED_OPTIONAL_PEER_TOTAL_BYTES
                    {
                        overflow = true;
                        break;
                    }
                    total_bytes = next_total_bytes;
                    names.push(peer_name.clone());
                }
            }
        }
        if overflow {
            None
        } else {
            names.sort();
            Some(names)
        }
    };

    ParsedRootManifestHints {
        name,
        version,
        optional_peer_names,
        has_bin,
    }
}

fn parse_manifest_identity_from_bytes(bytes: &[u8]) -> (Option<String>, Option<String>) {
    #[derive(serde::Deserialize)]
    struct ManifestIdentityOnly {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        version: Option<String>,
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (None, None);
    };
    let stripped = lpm_common::strip_utf8_bom_str(text);
    let Ok(parsed) = serde_json::from_str::<ManifestIdentityOnly>(stripped) else {
        return (None, None);
    };
    let name = parsed
        .name
        .map(super::object_record::clamp_manifest_name)
        .filter(|name| !name.is_empty());
    let version = parsed
        .version
        .map(super::object_record::clamp_manifest_version)
        .filter(|version| !version.is_empty());
    (name, version)
}

pub fn read_manifest_identity_from_dir(dir: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = lpm_common::read_file_capped(&dir.join("package.json"), 1024 * 1024) else {
        return (None, None);
    };
    parse_manifest_identity_from_bytes(&bytes)
}

pub fn read_manifest_name_from_dir(dir: &Path) -> Option<String> {
    read_manifest_identity_from_dir(dir).0
}

impl Store {
    /// Verifies once per probe batch that `objects/.lpm-object-meta` is a real
    /// non-symlink directory so per-target sidecar reads can skip repeating the
    /// parent `lstat`.
    pub fn verify_object_meta_parent(&self) -> bool {
        if self.file_cas.is_some() {
            return false;
        }
        let meta_dir = self
            .paths
            .objects_root
            .join(super::integrity::OBJECT_METADATA_DIR);
        std::fs::symlink_metadata(&meta_dir).is_ok_and(|metadata| {
            metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)
        })
    }

    /// Returns `true` when the store is on a writable filesystem and the tiers
    /// touched by opportunistic sidecar updates (`objects/`,
    /// `objects/.lpm-object-meta/`, and `build-entry-locks/` or its parent
    /// `v2/` root if absent) are owned by the current effective user
    /// (`uid == euid`) with owner write bit `0o200` set on Unix. Checking this
    /// BEFORE acquiring `adopt-<sri>.lock` prevents read-only warm installs
    /// from `chmod 0700`-ing a `0555` `build-entry-locks/` dir, prevents root
    /// from creating `root:root` lock files in another user's store, and
    /// avoids `EROFS` lock churn on read-only mounts.
    fn is_store_writable_for_sidecar_update(&self, object_dir: &Path) -> bool {
        if super::fs_util::path_is_on_readonly_filesystem(&self.paths.objects_root) {
            return false;
        }
        #[cfg(unix)]
        {
            if !dir_writable_for_current_user(&self.paths.objects_root, false) {
                return false;
            }
            if let Ok(record_path) = super::object_record::object_record_path(object_dir)
                && let Some(meta_dir) = record_path.parent()
                && match std::fs::symlink_metadata(meta_dir) {
                    Ok(meta) => !dir_writable_for_current_user_with_meta(meta_dir, &meta, false),
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                }
            {
                return false;
            }
            let locks_root = self.paths.build_entry_locks_root();
            match std::fs::symlink_metadata(locks_root) {
                Ok(meta) => dir_writable_for_current_user_with_meta(locks_root, &meta, false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    dir_writable_for_current_user(self.paths.root(), true)
                }
                Err(_) => false,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = object_dir;
            true
        }
    }

    /// Opportunistically backfills `manifest_name` and `manifest_version` into a
    /// canonical store `ObjectRecord` under non-blocking in-process and
    /// cross-process object locks. Callers holding `object_move_lock(sri).read()`
    /// must drop that guard first to avoid self-deadlock. Returns `true` iff the
    /// backfill actually persisted on disk.
    fn try_backfill_manifest_identity_locked(
        &self,
        sri: &str,
        object_dir: &Path,
        expected_record: &ObjectRecord,
        manifest_name: Option<&str>,
        manifest_version: Option<&str>,
    ) -> bool {
        let needs_name =
            expected_record.manifest_name.is_none() && manifest_name.is_some_and(|n| !n.is_empty());
        let needs_version = expected_record.manifest_version.is_none()
            && manifest_version.is_some_and(|v| !v.is_empty());
        if (!needs_name && !needs_version)
            || expected_record.adopted_link_pkg_dir.is_some()
            || !super::integrity::is_real_directory(object_dir)
            || !self.is_store_writable_for_sidecar_update(object_dir)
        {
            return false;
        }
        let Ok(_move_write_guard) = self.object_move_lock(sri).try_write() else {
            return false;
        };
        let Ok(Some(_adopt_lock)) = self.try_acquire_object_adopt_lock(sri) else {
            return false;
        };
        let persisted = super::object_record::backfill_manifest_identity_if_unchanged(
            object_dir,
            expected_record,
            manifest_name,
            manifest_version,
        );
        if persisted {
            self.record_object_meta_index_dirty(object_dir);
        }
        persisted
    }

    #[cfg(test)]
    fn try_backfill_manifest_name_locked(
        &self,
        sri: &str,
        object_dir: &Path,
        expected_record: &ObjectRecord,
        manifest_name: &str,
    ) -> bool {
        self.try_backfill_manifest_identity_locked(
            sri,
            object_dir,
            expected_record,
            Some(manifest_name),
            None,
        )
    }

    /// Acquire `adopt-<sri>.lock` with a brief bounded retry loop so transient
    /// contention from another sidecar update does not drop `verified_for`.
    fn acquire_object_adopt_lock_with_retry(
        &self,
        sri: &str,
    ) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, LpmError> {
        const RETRY_DELAYS_MS: &[u64] = &[1, 2, 5, 10, 20, 40, 80];
        for &delay_ms in RETRY_DELAYS_MS {
            match self.try_acquire_object_adopt_lock(sri)? {
                Some(guard) => return Ok(Some(guard)),
                None => {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
            }
        }
        self.try_acquire_object_adopt_lock(sri)
    }

    /// Record that a cold download for `(name, version)` verified against
    /// `sri`, appending `name@version` to the object record's bounded
    /// `verified_for` list (or external v3 sidecar). Returns `(persisted,
    /// new_record_identity)` so callers can refresh `ExtractedObject` fast-path
    /// sidecar identities after atomic replacement.
    pub fn record_verified_for_with_identity(
        &self,
        sri: &str,
        name: &str,
        version: &str,
    ) -> (bool, Option<RecordFileIdentity>) {
        if name.is_empty() || version.is_empty() {
            return (false, None);
        }
        let Ok(object_dir) = self.paths.object_dir(sri) else {
            return (false, None);
        };
        if !self.is_store_writable_for_sidecar_update(&object_dir) {
            return (false, None);
        }
        let _move_write_guard = self
            .object_move_lock(sri)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(Some(_adopt_lock)) = self.acquire_object_adopt_lock_with_retry(sri) else {
            return (false, None);
        };
        if self.file_cas.is_some() {
            let persisted = super::object_record::append_verified_for_sidecar_if_needed(
                &object_dir,
                sri,
                name,
                version,
            );
            return (persisted, None);
        }
        match super::object_record::append_verified_for_if_needed(&object_dir, sri, name, version) {
            Some(new_identity) => {
                if new_identity.is_some() {
                    self.record_object_meta_index_dirty(&object_dir);
                }
                (true, new_identity)
            }
            None => (false, None),
        }
    }

    /// Record that a cold download for `(name, version)` verified against `sri`.
    pub fn record_verified_for(&self, sri: &str, name: &str, version: &str) -> bool {
        self.record_verified_for_with_identity(sri, name, version).0
    }

    fn try_refresh_timestamps_locked(
        &self,
        sri: &str,
        object_dir: &Path,
        pending: &super::object_record::PendingTimestampRefresh,
    ) {
        if pending.expected_record.adopted_link_pkg_dir.is_some()
            || !super::integrity::is_real_directory(object_dir)
            || !self.is_store_writable_for_sidecar_update(object_dir)
        {
            return;
        }
        let Ok(_move_write_guard) = self.object_move_lock(sri).try_write() else {
            return;
        };
        let Ok(Some(_adopt_lock)) = self.try_acquire_object_adopt_lock(sri) else {
            return;
        };
        if super::object_record::refresh_timestamps_if_unchanged(object_dir, pending) {
            self.record_object_meta_index_dirty(object_dir);
        }
    }

    /// Lazily convert a pre-existing writable (`0644`/`0755`) Linux store object
    /// to read-only (`0444`/`0555`) regular files in place.
    ///
    /// Order invariant: strictly verify the old `ObjectRecord` FIRST so tampered
    /// objects are never blessed, `fchmod` regular files in place (preserving
    /// directories at `0755` and keeping all 6 drift anchors untouched), populate
    /// `tree_content_digest` + `expected_file_count` + `expected_total_bytes` if
    /// absent, and atomically write `ObjectRecord { readonly_files: true }`.
    /// Skips quietly once per run on ROFS or foreign-owned stores.
    #[cfg(target_os = "linux")]
    fn try_convert_writable_object_to_readonly_locked(
        &self,
        sri: &str,
        object_dir: &Path,
        policy: ObjectIntegrityPolicy,
    ) -> LazyReadonlyConversionOutcome {
        use std::sync::atomic::Ordering;

        if !self.readonly_hardlink_objects
            || !self.package_import_method.allows_hardlinks()
            || self.file_cas.is_some()
            || policy != ObjectIntegrityPolicy::Source
            || self.force_reverify
            || self
                .lazy_readonly_conversion_disabled
                .load(Ordering::Relaxed)
            || self
                .lazy_readonly_conversion_skipped
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(sri)
            || !super::integrity::is_real_directory(object_dir)
        {
            return LazyReadonlyConversionOutcome::Skipped;
        }
        let mark_skipped = || {
            self.lazy_readonly_conversion_skipped
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(sri.to_owned());
        };
        if !self.is_store_writable_for_sidecar_update(object_dir) {
            self.lazy_readonly_conversion_disabled
                .store(true, Ordering::Relaxed);
            return LazyReadonlyConversionOutcome::Skipped;
        }
        let Ok(_move_write_guard) = self.object_move_lock(sri).try_write() else {
            return LazyReadonlyConversionOutcome::Skipped;
        };
        let Ok(Some(_adopt_lock)) = self.try_acquire_object_adopt_lock(sri) else {
            return LazyReadonlyConversionOutcome::Skipped;
        };
        if super::integrity::object_identity_is_in_tree(object_dir) {
            mark_skipped();
            return LazyReadonlyConversionOutcome::Skipped;
        }
        let Some(mut record) = super::object_record::read_object_record(object_dir) else {
            return LazyReadonlyConversionOutcome::Skipped;
        };
        if record.source_sri != sri
            || record.readonly_files
            || record.adopted_link_pkg_dir.is_some()
            || record.object_integrity != source_object_integrity(sri)
        {
            if record.adopted_link_pkg_dir.is_some()
                || record.object_integrity != source_object_integrity(sri)
            {
                mark_skipped();
            }
            return LazyReadonlyConversionOutcome::Skipped;
        }

        // Verify the old record strictly BEFORE touching any permissions.
        // Evict ONLY on confirmed content-digest mismatch; metadata/ctime drift
        // (e.g. legacy store restored via tar/cp/Docker layer) or transient I/O
        // errors return `Skipped` so valid store objects remain reusable offline.
        let (blake3_digest, file_count, total_bytes) = if let Some(expected_blake3) =
            record.tree_content_digest.as_deref()
        {
            let Ok((actual_digest, files, bytes)) =
                super::tree_hash::compute_object_tree_blake3_content_digest(
                    object_dir, false, false,
                )
            else {
                return LazyReadonlyConversionOutcome::Skipped;
            };
            if actual_digest == expected_blake3 {
                (actual_digest, files, bytes)
            } else {
                // Retry with root OS metadata (`.DS_Store`, `Thumbs.db`,
                // `desktop.ini`) excluded before concluding corruption, matching
                // `verify_object_dir_deep`.
                let Ok((cleaned_digest, cleaned_files, cleaned_bytes)) =
                    super::tree_hash::compute_object_tree_blake3_content_digest(
                        object_dir, true, false,
                    )
                else {
                    return LazyReadonlyConversionOutcome::Skipped;
                };
                if cleaned_digest == expected_blake3 {
                    if try_strip_root_os_junk_files(object_dir).is_err() {
                        return LazyReadonlyConversionOutcome::Skipped;
                    }
                    (cleaned_digest, cleaned_files, cleaned_bytes)
                } else {
                    // When a package legitimately shipped one root OS junk file
                    // (for example `.DS_Store`) and the OS later created another
                    // (`Thumbs.db`), neither all-included nor all-excluded
                    // matches. Check proper subsets of present root junk files
                    // so only unshipped OS-added junk is stripped.
                    let mut present_junk = Vec::new();
                    for name in super::tree_hash::ROOT_OS_JUNK_NAMES {
                        match object_dir.join(name).symlink_metadata() {
                            Ok(meta) if meta.file_type().is_file() => present_junk.push(name),
                            Ok(_) => {}
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(_) => return LazyReadonlyConversionOutcome::Skipped,
                        }
                    }
                    let mut matched_subset = None;
                    if present_junk.len() >= 2 {
                        let subset_limit = (1usize << present_junk.len()) - 1;
                        let mut excluded = Vec::with_capacity(present_junk.len());
                        for mask in 1..subset_limit {
                            excluded.clear();
                            for (idx, name) in present_junk.iter().enumerate() {
                                if (mask & (1usize << idx)) != 0 {
                                    excluded.push(*name);
                                }
                            }
                            let Ok((subset_digest, subset_files, subset_bytes)) =
                                super::tree_hash::compute_object_tree_blake3_content_digest_excluding_root_junk(
                                    object_dir,
                                    &excluded,
                                    false,
                                )
                            else {
                                return LazyReadonlyConversionOutcome::Skipped;
                            };
                            if subset_digest == expected_blake3 {
                                if try_strip_named_root_os_junk_files(object_dir, &excluded)
                                    .is_err()
                                {
                                    return LazyReadonlyConversionOutcome::Skipped;
                                }
                                matched_subset = Some((subset_digest, subset_files, subset_bytes));
                                break;
                            }
                        }
                    }
                    if let Some(matched) = matched_subset {
                        matched
                    } else {
                        let _ = super::integrity::remove_unusable_object_dir(
                            object_dir,
                            "lazy readonly conversion integrity mismatch",
                        );
                        return LazyReadonlyConversionOutcome::EvictedCorrupt;
                    }
                }
            }
        } else {
            let verified_old = if record.tree_snapshot.metadata_basis
                == MetadataBasis::StructuralWindow
            {
                match verify_structural_window_record(
                    object_dir,
                    &record,
                    ObjectIntegrityPolicy::Source,
                    false,
                ) {
                    Ok(true) => true,
                    Ok(false) => {
                        mark_skipped();
                        return LazyReadonlyConversionOutcome::Skipped;
                    }
                    Err(_) => return LazyReadonlyConversionOutcome::Skipped,
                }
            } else {
                let Ok(actual_meta) = compute_tree_metadata_integrities(object_dir) else {
                    return LazyReadonlyConversionOutcome::Skipped;
                };
                let strict_match = actual_meta.metadata == record.tree_snapshot.metadata_integrity
                    || (trust_restored_store_enabled(policy)
                        && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                            == Some(actual_meta.metadata_no_ctime.as_str()));
                if strict_match {
                    true
                } else if record.tree_snapshot.content_integrity
                    != source_object_integrity(&record.source_sri)
                {
                    let schema = record.tree_snapshot.content_schema();
                    match compute_object_tree_integrities_for_schema(object_dir, schema) {
                        Ok(tree) if tree.content == record.tree_snapshot.content_integrity => true,
                        Ok(_) => {
                            let _ = super::integrity::remove_unusable_object_dir(
                                object_dir,
                                "lazy readonly conversion content integrity mismatch",
                            );
                            return LazyReadonlyConversionOutcome::EvictedCorrupt;
                        }
                        Err(_) => return LazyReadonlyConversionOutcome::Skipped,
                    }
                } else {
                    // Legacy source-policy record without a content digest whose
                    // metadata/ctime drifted (e.g. cache restore or container
                    // copy): leave intact and reusable instead of evicting, and
                    // memoize so this process does not re-walk on every check.
                    mark_skipped();
                    return LazyReadonlyConversionOutcome::Skipped;
                }
            };
            if !verified_old {
                mark_skipped();
                return LazyReadonlyConversionOutcome::Skipped;
            }
            if try_strip_root_os_junk_files(object_dir).is_err() {
                return LazyReadonlyConversionOutcome::Skipped;
            }
            let Ok((digest, files, bytes)) =
                super::tree_hash::compute_object_tree_blake3_content_digest(
                    object_dir, false, false,
                )
            else {
                return LazyReadonlyConversionOutcome::Skipped;
            };
            // Persist `tree_content_digest` + completeness counts BEFORE `fchmod`
            // so a crash mid-conversion leaves a verifiable BLAKE3 anchor.
            record.tree_content_digest = Some(digest.clone());
            if record.expected_file_count.is_none() {
                record.expected_file_count = Some(files);
            }
            if record.expected_total_bytes.is_none() {
                record.expected_total_bytes = Some(bytes);
            }
            if let Err(err) = super::object_record::replace_object_record(object_dir, &record) {
                if let LpmError::Io(io_err) = &err
                    && matches!(
                        io_err.raw_os_error(),
                        Some(libc::EROFS | libc::EACCES | libc::EPERM)
                    )
                {
                    self.lazy_readonly_conversion_disabled
                        .store(true, Ordering::Relaxed);
                }
                return LazyReadonlyConversionOutcome::Skipped;
            }
            (digest, files, bytes)
        };

        match fchmod_regular_files_readonly_in_place(object_dir) {
            Ok(()) => {}
            Err(err) => {
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EROFS | libc::EACCES | libc::EPERM)
                ) {
                    self.lazy_readonly_conversion_disabled
                        .store(true, Ordering::Relaxed);
                }
                return LazyReadonlyConversionOutcome::Skipped;
            }
        }

        let Ok(post_meta) = compute_tree_metadata_integrities(object_dir) else {
            return LazyReadonlyConversionOutcome::Skipped;
        };
        record
            .tree_snapshot
            .reset_to_strict_metadata(post_meta.metadata, post_meta.metadata_no_ctime);
        record.readonly_files = true;
        if record.tree_content_digest.is_none() {
            record.tree_content_digest = Some(blake3_digest);
        }
        if record.expected_file_count.is_none() {
            record.expected_file_count = Some(file_count);
        }
        if record.expected_total_bytes.is_none() {
            record.expected_total_bytes = Some(total_bytes);
        }
        if super::object_record::replace_object_record(object_dir, &record).is_err() {
            return LazyReadonlyConversionOutcome::Skipped;
        }
        self.record_object_meta_index_dirty(object_dir);
        LazyReadonlyConversionOutcome::Converted {
            files: record.expected_file_count.unwrap_or(file_count),
            bytes: record.expected_total_bytes.unwrap_or(total_bytes),
        }
    }

    /// Reads the cached manifest identity (`manifest_name`, `manifest_version`,
    /// `verified_for`) for a warm-linked target using the `ObjectRecord`
    /// sidecar when populated (zero `package.json` reads on current v2 objects),
    /// falling back to `materialized_dir/package.json` for legacy in-tree
    /// objects, pre-existing records without `manifest_name`/`manifest_version`,
    /// missing sidecars, or file-CAS stores. Only values read from the canonical
    /// `object_dir` are eligible for global sidecar backfill.
    pub fn read_warm_manifest_identity(
        &self,
        sri: &str,
        materialized_dir: &Path,
        meta_parent_verified: bool,
    ) -> super::object_record::WarmManifestIdentity {
        self.read_warm_manifest_identity_and_hints_inner(
            sri,
            materialized_dir,
            meta_parent_verified,
            None,
            None,
        )
        .0
    }

    pub fn read_warm_manifest_identity_in_batch(
        &self,
        sri: &str,
        materialized_dir: &Path,
        meta_parent_verified: bool,
        batch: &ReusableObjectValidationBatch,
    ) -> super::object_record::WarmManifestIdentity {
        self.read_warm_manifest_identity_and_hints_inner(
            sri,
            materialized_dir,
            meta_parent_verified,
            None,
            Some(batch),
        )
        .0
    }

    pub fn read_warm_manifest_identity_and_hints_in_batch(
        &self,
        sri: &str,
        materialized_dir: &Path,
        meta_parent_verified: bool,
        expected_identity: Option<(&str, &str)>,
        batch: &ReusableObjectValidationBatch,
    ) -> (
        super::object_record::WarmManifestIdentity,
        Option<super::object_record::WarmLinkMetaHints>,
    ) {
        self.read_warm_manifest_identity_and_hints_inner(
            sri,
            materialized_dir,
            meta_parent_verified,
            expected_identity,
            Some(batch),
        )
    }

    fn warm_link_meta_hints_from_record(
        record: &super::object_record::ObjectRecord,
    ) -> super::object_record::WarmLinkMetaHints {
        super::object_record::WarmLinkMetaHints {
            readonly_files: record.readonly_files,
            no_lifecycle_scripts: record.no_lifecycle_scripts,
            no_optional_peers: record.no_optional_peers,
            optional_peer_names: record.optional_peer_names.clone(),
            has_bin: record.has_bin,
            package_json_ino: record.package_json_ino,
            package_json_mtime_nanos: record.package_json_mtime_nanos,
        }
    }

    fn read_warm_manifest_identity_and_hints_inner(
        &self,
        sri: &str,
        materialized_dir: &Path,
        meta_parent_verified: bool,
        expected_identity: Option<(&str, &str)>,
        batch: Option<&ReusableObjectValidationBatch>,
    ) -> (
        super::object_record::WarmManifestIdentity,
        Option<super::object_record::WarmLinkMetaHints>,
    ) {
        if self.file_cas.is_none()
            && meta_parent_verified
            && let Ok(object_dir) = self.paths.object_dir(sri)
        {
            if let Some(batch) = batch
                && let Some(segment) = object_dir.file_name().and_then(|n| n.to_str())
                && let Some(record) = batch.lookup_verified_record(self, &object_dir, segment)
                && record.source_sri == sri
                && record.manifest_name.is_some()
                && record.manifest_version.is_some()
            {
                let identity = super::object_record::WarmManifestIdentity {
                    manifest_name: record.manifest_name.clone(),
                    manifest_version: record.manifest_version.clone(),
                    verified_for: record.verified_for.clone(),
                };
                let identity_matches = expected_identity.is_none_or(|(name, version)| {
                    identity.matches_requested_identity(name, version)
                });
                if identity_matches {
                    let hints = Self::warm_link_meta_hints_from_record(&record);
                    return (identity, Some(hints));
                }
            }
            if let Some(record) =
                super::object_record::read_object_record_with_parent_check(&object_dir, false)
            {
                if batch.is_some_and(|b| !b.bypassed_meta_index(self)) {
                    self.record_object_meta_index_dirty(&object_dir);
                }
                let hints = Self::warm_link_meta_hints_from_record(&record);
                if record.manifest_name.is_some() && record.manifest_version.is_some() {
                    return (
                        super::object_record::WarmManifestIdentity {
                            manifest_name: record.manifest_name,
                            manifest_version: record.manifest_version,
                            verified_for: record.verified_for,
                        },
                        Some(hints),
                    );
                }
                if record.adopted_link_pkg_dir.is_none()
                    && super::integrity::is_real_directory(&object_dir)
                {
                    let (canonical_name, canonical_version) =
                        read_manifest_identity_from_dir(&object_dir);
                    if canonical_name.is_some() || canonical_version.is_some() {
                        self.try_backfill_manifest_identity_locked(
                            sri,
                            &object_dir,
                            &record,
                            canonical_name.as_deref(),
                            canonical_version.as_deref(),
                        );
                        return (
                            super::object_record::WarmManifestIdentity {
                                manifest_name: record.manifest_name.or(canonical_name),
                                manifest_version: record.manifest_version.or(canonical_version),
                                verified_for: record.verified_for,
                            },
                            Some(hints),
                        );
                    }
                }
                let (mat_name, mat_version) = read_manifest_identity_from_dir(materialized_dir);
                return (
                    super::object_record::WarmManifestIdentity {
                        manifest_name: record.manifest_name.or(mat_name),
                        manifest_version: record.manifest_version.or(mat_version),
                        verified_for: record.verified_for,
                    },
                    Some(hints),
                );
            }
        }
        let (manifest_name, manifest_version) = read_manifest_identity_from_dir(materialized_dir);
        (
            super::object_record::WarmManifestIdentity {
                manifest_name,
                manifest_version,
                verified_for: Vec::new(),
            },
            None,
        )
    }

    pub fn read_warm_manifest_name(
        &self,
        sri: &str,
        materialized_dir: &Path,
        meta_parent_verified: bool,
    ) -> Option<String> {
        self.read_warm_manifest_identity(sri, materialized_dir, meta_parent_verified)
            .manifest_name
    }
}

/// Object directory just produced or validated by an extraction call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedObject {
    path: PathBuf,
    source_sri: String,
    object_integrity: FreshObjectIntegrity,
    /// Present when this process won the object publish rename and knows the
    /// exact freshly written `ObjectRecord` and its on-disk identity, letting
    /// direct-rename adoption verify via one `lstat` instead of re-reading JSON.
    published_record: Option<Arc<ObjectRecord>>,
    published_record_identity: Option<RecordFileIdentity>,
    manifest_name: Option<String>,
    manifest_version: Option<String>,
    verified_for: Vec<String>,
}

impl ExtractedObject {
    /// Path to the extracted object directory in the store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return `(readonly_files, clean_package_root)` directly from the in-memory
    /// freshly published `ObjectRecord` after verifying the record describes a
    /// canonical `objects/<sri>` entry (not an adopted `links/` entry) and its
    /// on-disk record + object-dir identity still matches (protecting against
    /// concurrent `--force` swaps or security backfill clearing
    /// `clean_package_root`). Returns `None` when the record identity is
    /// unavailable or has changed so callers re-read `<sri>.json`.
    pub fn materialization_flags(&self) -> Option<(bool, bool)> {
        let record = self.published_record.as_ref()?;
        if record.adopted_link_pkg_dir.is_some() {
            return None;
        }
        let identity = self.published_record_identity?;
        if !identity.matches_object_dir(&self.path) {
            return None;
        }
        Some((record.readonly_files, record.clean_package_root))
    }

    /// Cached `has_bundled_node_modules` hint from this process's cold extraction.
    pub fn has_bundled_node_modules(&self) -> Option<bool> {
        self.published_record
            .as_ref()
            .and_then(|record| record.has_bundled_node_modules)
    }

    /// Freshly published objects always carry `0o755` owner-writable root dir mode.
    pub fn object_dir_owner_writable(&self) -> bool {
        self.published_record.is_some()
    }

    /// Returns `true` when this process won the canonical `objects/<sri>`
    /// publish rename (not an adopted link entry) and the on-disk record and
    /// object-dir identity at `self.path` still match what this process wrote.
    pub fn was_published_by_this_process(&self) -> bool {
        self.published_record
            .as_ref()
            .is_some_and(|record| record.adopted_link_pkg_dir.is_none())
            && self
                .published_record_identity
                .is_some_and(|identity| identity.matches_object_dir(&self.path))
    }

    /// Returns `true` when this freshly published object's `package.json` was
    /// verified to contain no `peerDependenciesMeta` / optional peers.
    pub fn no_optional_peers(&self) -> bool {
        self.published_record
            .as_ref()
            .is_some_and(|record| record.no_optional_peers)
    }

    /// Cached unshadowed optional `peerDependencies` names parsed during cold extraction.
    pub fn optional_peer_names(&self) -> Option<&[String]> {
        self.published_record
            .as_ref()
            .and_then(|record| record.optional_peer_names.as_deref())
    }

    /// Cached `has_bin` hint parsed during cold extraction.
    pub fn has_bin(&self) -> Option<bool> {
        self.published_record
            .as_ref()
            .and_then(|record| record.has_bin)
    }

    /// Returns `true` when this freshly published object's `package.json` was
    /// verified scriptless with no root `binding.gyp`.
    pub fn no_lifecycle_scripts(&self) -> bool {
        self.published_record
            .as_ref()
            .is_some_and(|record| record.no_lifecycle_scripts)
    }

    pub fn manifest_name(&self) -> Option<&str> {
        self.manifest_name.as_deref().or_else(|| {
            self.published_record
                .as_ref()
                .and_then(|record| record.manifest_name.as_deref())
        })
    }

    pub fn manifest_version(&self) -> Option<&str> {
        self.manifest_version.as_deref().or_else(|| {
            self.published_record
                .as_ref()
                .and_then(|record| record.manifest_version.as_deref())
        })
    }

    pub fn verified_for(&self) -> &[String] {
        if !self.verified_for.is_empty() {
            &self.verified_for
        } else if let Some(record) = self.published_record.as_ref() {
            &record.verified_for
        } else {
            &[]
        }
    }

    pub fn matches_requested_identity(&self, name: &str, version: &str) -> bool {
        super::object_record::identity_matches_requested(
            self.manifest_name(),
            self.manifest_version(),
            self.verified_for(),
            name,
            version,
        )
    }

    /// Returns `true` iff `(name, version)` is explicitly listed in `verified_for`.
    pub fn has_verified_for(&self, name: &str, version: &str) -> bool {
        self.verified_for().iter().any(|entry| {
            entry
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('@'))
                == Some(version)
        })
    }

    /// Record a freshly verified `(name, version)` coordinate in memory on this
    /// `ExtractedObject` after persisting it to the store sidecar.
    pub fn record_verified_for_in_memory(&mut self, name: &str, version: &str) {
        if self.verified_for.is_empty()
            && let Some(record) = self.published_record.as_ref()
            && !record.verified_for.is_empty()
        {
            self.verified_for = record.verified_for.clone();
        }
        if let Some(entry) = super::object_record::format_verified_for_entry(name, version)
            && self.verified_for.len() < super::object_record::MAX_VERIFIED_FOR_ENTRIES
            && !self.verified_for.iter().any(|existing| existing == &entry)
        {
            self.verified_for.push(entry);
        }
    }

    /// Refresh the cached on-disk record file identity after an atomic sidecar
    /// update (such as persisting `verified_for`) so downstream linkers keep
    /// their single-`lstat` fast path and pre-rename directory binding.
    pub fn refresh_published_record_identity(&mut self, identity: Option<RecordFileIdentity>) {
        if let Some(mut new_identity) = identity {
            if let Some(previous) = self.published_record_identity {
                new_identity.preserve_dir_binding_from(previous);
            }
            self.published_record_identity = Some(new_identity);
        }
    }

    /// Convert a freshly extracted object into its `(source_sri, ReusableObject)`
    /// pair so callers in the same install can skip redundant disk re-validation.
    pub fn into_reusable(self) -> (String, ReusableObject) {
        let fallback_manifest_name = self.manifest_name.clone();
        let fallback_manifest_version = self.manifest_version.clone();
        let fallback_verified_for = self.verified_for.clone();
        let (
            readonly_files,
            clean_package_root,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_name,
            manifest_version,
            verified_for,
            published_record_identity,
            expected_file_count,
            expected_total_bytes,
        ) = if let Some((ro, clean)) = self.materialization_flags() {
            let (expected_file_count, expected_total_bytes) = self
                .published_record
                .as_deref()
                .map_or((None, None), |rec| {
                    (rec.expected_file_count, rec.expected_total_bytes)
                });
            (
                ro,
                clean,
                self.no_optional_peers(),
                self.no_lifecycle_scripts(),
                self.manifest_name().map(str::to_string),
                self.manifest_version().map(str::to_string),
                self.verified_for().to_vec(),
                self.published_record_identity,
                expected_file_count,
                expected_total_bytes,
            )
        } else if !super::integrity::object_identity_is_in_tree(&self.path)
            && let Some(record) = read_object_record(&self.path)
            && record.source_sri == self.source_sri
        {
            let mut merged_verified = record.verified_for;
            for entry in fallback_verified_for {
                if !merged_verified.iter().any(|e| e == &entry)
                    && merged_verified.len() < super::object_record::MAX_VERIFIED_FOR_ENTRIES
                {
                    merged_verified.push(entry);
                }
            }
            (
                record.readonly_files,
                record.clean_package_root,
                record.no_optional_peers,
                record.no_lifecycle_scripts,
                record.manifest_name.or(fallback_manifest_name),
                record.manifest_version.or(fallback_manifest_version),
                merged_verified,
                None,
                record.expected_file_count,
                record.expected_total_bytes,
            )
        } else {
            (
                false,
                false,
                false,
                false,
                fallback_manifest_name,
                fallback_manifest_version,
                fallback_verified_for,
                None,
                None,
                None,
            )
        };
        (
            self.source_sri,
            ReusableObject {
                path: self.path,
                object_integrity: self.object_integrity.into_verified(),
                readonly_files,
                clean_package_root,
                no_optional_peers,
                no_lifecycle_scripts,
                manifest_name,
                manifest_version,
                verified_for,
                published_record_identity,
                expected_file_count,
                expected_total_bytes,
            },
        )
    }
}

/// Single sibling-dep symlink to create inside
/// `links/<graph-key>/node_modules/<dep_local>/`.
#[derive(Debug, Clone)]
pub struct DepLink {
    /// Local name as it should appear in the consumer's `node_modules/`
    /// (e.g. `debug`, or `strip-ansi-cjs` for an aliased dep).
    pub local: String,
    /// Target's [`GraphKey`]. The symlink points at
    /// `../../<target.dir_name>/node_modules/<target.name>/`.
    /// Stored as `Arc` so the key can be shared across multiple consumers
    /// that depend on the same target without cloning the name/version strings.
    pub target: Arc<GraphKey>,
}

impl DepLink {
    fn into_meta_dep(self) -> LinkMetaDep {
        LinkMetaDep {
            local: self.local,
            target_graph_key: self.target.digest_hex(),
            target_name: self.target.name().to_string(),
            target_version: self.target.version().to_string(),
        }
    }
}

/// Result of [`Store::populate_link_entry`].
#[derive(Debug, Clone)]
pub struct LinkEntry {
    /// Final on-disk path: `~/.lpm/store/v2/links/<graph-key>/`.
    pub link_dir: PathBuf,
    /// Whether the entry was newly populated this call (`true`) or
    /// already existed and we short-circuited (`false`).
    pub freshly_populated: bool,
    /// Sidecar payload.
    ///
    /// `Some` only when [`Self::freshly_populated`] is `true`. On a
    /// cache hit, callers that need the sidecar must read it lazily
    /// via [`crate::v2::LinkMeta::read_from`] from [`Self::link_dir`]
    /// — eager read+parse here would cost a JSON round-trip per
    /// package on warm installs (~30 µs × 256 packages adds up).
    pub sidecar: Option<LinkMeta>,
    /// Best-effort wall-clock attribution for this populate call.
    pub timings: LinkEntryTimings,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkEntryTimings {
    pub total_ms: u128,
    pub reuse_check_ms: u128,
    pub touch_ns: u128,
    pub object_integrity_ms: u128,
    pub materialize_ms: u128,
    pub snapshot_ms: u128,
    pub symlink_ms: u128,
    pub sidecar_ms: u128,
    pub rename_ms: u128,
    pub collision_recovery_ms: u128,
    /// Acquiring the exclusive build lock a fresh populate takes: creating
    /// its lock file and waiting for any other populate of the entry.
    pub build_lock_wait_ns: u64,
    /// Waiting for a slot among the volume's concurrent populate writers,
    /// on volumes that limit them.
    pub populate_gate_wait_ns: u64,
    /// Populating after writer admission, through the rename that published
    /// or lost the entry, including collision recovery. The writer slot, on
    /// volumes that have one, is held throughout.
    pub populate_ns: u64,
    /// The entry took a copy of its object made earlier in the install
    /// instead of copying the object itself.
    pub adopted_preclone: bool,
    /// Waiting for a background copy of the object to finish, which the
    /// entry takes unless the copy failed.
    pub preclone_wait_ns: u64,
}

#[inline]
fn nanos_between(start: std::time::Instant, end: std::time::Instant) -> u64 {
    u64::try_from(end.duration_since(start).as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Clone)]
struct AdoptedPrecheck {
    source_sri: String,
    record_path: PathBuf,
    record_stamp: super::warm_index::FileStamp,
    snapshot_stamp: super::warm_index::FileStamp,
    snapshot_embedded: bool,
    snapshot: super::integrity::TreeSnapshot,
}

struct PendingColdWarmEntry {
    key: Arc<GraphKey>,
    final_dir: PathBuf,
    source_sri: String,
    deps: Vec<DepLink>,
    self_adopted: bool,
    embedded_snapshot: bool,
    pkg_dir_stamp: super::warm_index::FileStamp,
    pkg_json_stamp: super::warm_index::FileStamp,
    sidecar_stamp: super::warm_index::FileStamp,
    snapshot_stamp: super::warm_index::FileStamp,
    dep_dirs_fingerprint: [u8; 16],
    object_record_stamp: super::warm_index::FileStamp,
}

struct WarmIndexCell {
    index: std::sync::OnceLock<std::sync::RwLock<super::warm_index::WarmLinkIndex>>,
    flush_lock: std::sync::Mutex<()>,
    pending_tombstones: std::sync::Mutex<Vec<[u8; 32]>>,
    /// Tracks keys invalidated while `flush_warm_link_index` is capturing
    /// `pending_cold_entries` outside the `index` lock so a concurrent
    /// invalidation can never be resurrected by a cold capture in flight.
    cold_flush_invalidated: std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>>,
    /// Freshly populated scriptless Source-policy link entries queued during a
    /// cold install and materialized into `warm-link-index.bin` once at
    /// `flush_warm_link_index()` (using standard 2s non-racy capture on all
    /// volumes — including Windows NTFS/ReFS — and `FLAG_FINE_CTIME_CAPTURED`
    /// on Linux 6.13+ `FS_MGTIME` & macOS APFS when clone guards are trusted).
    pending_cold_entries:
        std::sync::Mutex<std::collections::HashMap<[u8; 32], PendingColdWarmEntry>>,
    scriptless_pkg_dirs: std::sync::RwLock<std::collections::HashSet<PathBuf>>,
    /// One-install cache populated when `verify_adopted_object_reusable`
    /// succeeds via its O(1) shallow-guard fast path, avoiding 2nd/3rd
    /// redundant reads of the embedded or standalone tree snapshot, shallow
    /// guard `lstat`s, `object.json`, and `resolve_adopted_link_details` in
    /// `link_entry_is_reusable` and `record_warm_link_entry` during
    /// `first-warm` installs.
    adopted_prechecks: std::sync::RwLock<std::collections::HashMap<PathBuf, AdoptedPrecheck>>,
}

impl WarmIndexCell {
    fn new() -> Self {
        Self {
            index: std::sync::OnceLock::new(),
            flush_lock: std::sync::Mutex::new(()),
            pending_tombstones: std::sync::Mutex::new(Vec::new()),
            cold_flush_invalidated: std::sync::Mutex::new(None),
            pending_cold_entries: std::sync::Mutex::new(std::collections::HashMap::new()),
            scriptless_pkg_dirs: std::sync::RwLock::new(std::collections::HashSet::new()),
            adopted_prechecks: std::sync::RwLock::new(std::collections::HashMap::new()),
        }
    }
}

/// Scoped RAII handle for a [`Store::start_link_preclones_session`] session.
///
/// Ensures `finish_link_preclones()` is called **if and only if** this install
/// actually started a preclone session, and always releases the session on
/// early `?` error returns or cancellation without prematurely tearing down
/// sibling workspace members' active preclones.
#[derive(Debug)]
pub struct LinkPrecloneSessionGuard {
    store: Option<Store>,
}

impl LinkPrecloneSessionGuard {
    /// Explicitly finish this preclone session (for example inside
    /// `tokio::task::spawn_blocking`) and disarm `Drop`.
    pub fn finish(mut self) {
        if let Some(store) = self.store.take() {
            store.finish_link_preclones();
        }
    }
}

impl Drop for LinkPrecloneSessionGuard {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            store.finish_link_preclones();
        }
    }
}

impl std::fmt::Debug for WarmIndexCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmIndexCell").finish_non_exhaustive()
    }
}

/// I/O front-end for the v2 store.
///
/// Holds the [`StoreV2Paths`] and exposes the two write entry points:
/// [`Self::extract_object`] (object population) and
/// [`Self::populate_link_entry`] (link entry + sidecar), plus the
/// read-side helpers below.
#[derive(Debug, Clone)]
pub struct Store {
    paths: StoreV2Paths,
    file_cas: Option<FileCas>,
    migration_paths: Option<StoreV2Paths>,
    object_integrity_policy: ObjectIntegrityPolicy,
    security_analysis_policy: SecurityAnalysisPolicy,
    stream_staging_swept: Arc<std::sync::atomic::AtomicBool>,
    pending_object_meta_index_updates:
        Arc<std::sync::Mutex<std::collections::HashMap<String, bool>>>,
    cached_object_meta_index: Arc<std::sync::Mutex<Option<CachedObjectMetaIndex>>>,
    warm_index: Arc<WarmIndexCell>,
    bypass_warm_index: bool,
    /// Force deep verification / atomic replacement of existing store objects
    /// and link entries (`lpm install --force`).
    force_reverify: bool,
    /// Extract regular files as read-only (`0o444 | exec_bits`) with BLAKE3
    /// tree digests on non-reflink Linux volumes so project-local virtual
    /// stores can safely hardlink immutable global objects.
    readonly_hardlink_objects: bool,
    package_import_method: lpm_common::PackageImportMethod,
    #[cfg(target_os = "linux")]
    lazy_readonly_conversion_disabled: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    lazy_readonly_conversion_skipped: Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
    /// SRIs already freshly published or deeply verified during this `Store`
    /// handle's `--force` run, avoiding repeated tree walks across shared link
    /// entries and workspace members.
    verified_force_sris: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Copies of objects published during this install that link entries
    /// can adopt; shared by every clone of this store.
    #[cfg(unix)]
    link_preclones: Arc<std::sync::RwLock<Option<Arc<super::link_preclone::LinkPreclones>>>>,
    /// Number of active `start_link_preclones()` sessions sharing this `Store`
    /// handle (e.g. concurrent workspace members sharing one `Store`).
    #[cfg(unix)]
    link_preclone_sessions: Arc<std::sync::atomic::AtomicUsize>,
    /// Whether this store has looked for link-entry copies an interrupted
    /// install left, which it does once, on its first publish.
    #[cfg(unix)]
    link_staging_swept: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    cap_concurrent_link_populates: Arc<std::sync::OnceLock<bool>>,
    #[cfg(target_os = "linux")]
    linux_direct_link_rename: Arc<std::sync::OnceLock<bool>>,
    /// Latches `true` for this store handle if a direct-rename attempt ever
    /// hits `EXDEV` (e.g. Bcachefs same-`st_dev` subvolumes or XFS `projid`
    /// quota boundaries), avoiding repeated failing renames + rollbacks.
    #[cfg(target_os = "linux")]
    linux_direct_link_rename_exdev: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    volume_has_fine_ctime: Arc<std::sync::OnceLock<bool>>,
    #[cfg(windows)]
    windows_direct_link_rename: Arc<std::sync::OnceLock<bool>>,
    allow_direct_link_rename: bool,
    verified_coordinate: Option<Arc<(String, String)>>,
    #[cfg(target_os = "macos")]
    volume_is_apfs: Arc<std::sync::OnceLock<bool>>,
    #[cfg(target_os = "macos")]
    store_root_is_apfs: Arc<std::sync::OnceLock<bool>>,
    /// Cached once both `objects/` and `links/` exist on Linux/macOS so
    /// `uses_direct_link_rename` avoids two `lstat`s per package.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    objects_links_same_device: Arc<std::sync::OnceLock<bool>>,
    #[cfg(test)]
    object_publish_barriers: Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
    #[cfg(test)]
    copies_link_entries_early_on_any_volume: bool,
    #[cfg(test)]
    distrusts_clone_guards: bool,
    #[cfg(test)]
    stream_staging_hooks: StreamStagingHooks,
}

/// Points inside streamed-object staging where a test runs code standing in
/// for another process on the same store.
#[cfg(test)]
#[derive(Clone, Default)]
struct StreamStagingHooks {
    /// Runs once a new staging directory exists.
    made: Option<StreamStagingHook>,
    /// Runs for each abandoned staging directory a sweep holds the lock of,
    /// before it sets the directory aside.
    found: Option<StreamStagingHook>,
}

#[cfg(test)]
type StreamStagingHook = Arc<dyn Fn(&Path) + Send + Sync>;

#[cfg(test)]
impl std::fmt::Debug for StreamStagingHooks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StreamStagingHooks")
    }
}

static CLONE_GUARDS_DISTRUSTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Stop taking clone-preserved guards at once for the rest of this process,
/// because something it runs may edit dependency packages in place: the
/// install scripts of a project being installed, or dependency builds
/// without write containment. Those can edit below the package root, where
/// no guard looks, so each link is walked on its first reuse after its
/// clone, as on any volume whose clone change times can't be trusted. Links
/// this process publishes or checks keep no guard at all, so a later install,
/// with or without such scripts, walks them too. A walk by an install without
/// such scripts heals an unchanged clone to a strict snapshot, which later
/// reuses trust once it is past the racily clean window.
pub fn distrust_clone_guards() {
    CLONE_GUARDS_DISTRUSTED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this process has called [`distrust_clone_guards`].
#[inline]
pub fn clone_guards_distrusted() -> bool {
    CLONE_GUARDS_DISTRUSTED.load(std::sync::atomic::Ordering::Relaxed)
}

/// How far link reuse may rely on a clone-preserved or strict shallow guard.
#[derive(Debug, Clone, Copy)]
struct CloneTrust {
    /// The volume stamps change times finely enough for the clone window to
    /// tell a later change from the clone (`FS_MGTIME` on Linux 6.13+ / APFS).
    volume: bool,
    /// This process has not called [`distrust_clone_guards`], so non-racy
    /// (>2s old) strict shallow guards remain valid on any filesystem.
    non_racy_guard: bool,
    /// `volume && non_racy_guard`: sub-2s clone-capture guards may stand for
    /// the tree immediately after populate.
    guard: bool,
}

/// What became of the package files a link entry was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEntryFiles {
    /// They are all there as they were, perhaps among others.
    Kept,
    /// One of them was changed or removed.
    Changed,
}

/// Outcome of deep-verifying a single v2 object directory or adopted object record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2ObjectVerifyOutcome {
    /// True when the object's file bytes were hashed against a recorded tree content digest.
    pub content_rehashed: bool,
    /// True when the object was verified against its recorded tree metadata baseline.
    pub metadata_compared: bool,
    /// Present when the object failed verification.
    pub issue: Option<String>,
}

impl V2ObjectVerifyOutcome {
    fn ok(content_rehashed: bool) -> Self {
        Self {
            content_rehashed,
            metadata_compared: !content_rehashed,
            issue: None,
        }
    }

    fn corrupted(issue: String) -> Self {
        Self {
            content_rehashed: false,
            metadata_compared: false,
            issue: Some(issue),
        }
    }
}

impl Store {
    /// Starts copying each object this store publishes, in the background, so
    /// link entries populated later in the install take a ready copy by
    /// rename instead of copying the object while the install waits on them.
    /// Worth it while an install resolves and fetches before it links, where
    /// [`Self::copies_link_entries_early`]. A no-op elsewhere, when copies are
    /// already being made, and for a CAS-backed store, which links from its
    /// blobs.
    pub fn start_link_preclones(&self) -> Result<(), LpmError> {
        let _ = self.start_link_preclones_counted()?;
        Ok(())
    }

    /// Like [`Self::start_link_preclones`], returning a scoped RAII guard when
    /// a session was started so callers sharing a workspace [`Store`] cannot
    /// under-decrement or over-decrement `link_preclone_sessions`.
    pub fn start_link_preclones_session(
        &self,
    ) -> Result<Option<LinkPrecloneSessionGuard>, LpmError> {
        if self.start_link_preclones_counted()? {
            Ok(Some(LinkPrecloneSessionGuard {
                store: Some(self.clone()),
            }))
        } else {
            Ok(None)
        }
    }

    #[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
    fn start_link_preclones_counted(&self) -> Result<bool, LpmError> {
        #[cfg(unix)]
        if self.file_cas.is_none() && self.copies_link_entries_early() {
            let mut slot = self
                .link_preclones
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(super::link_preclone::shared_for_root(self.paths.root())?);
                // Starting swept what an interrupted install left.
                self.link_staging_swept
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            self.link_preclone_sessions
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            return Ok(true);
        }
        Ok(false)
    }

    /// Lets go of this store's copies; once no store in the process still
    /// uses them, copying stops and copies no link entry took are removed.
    pub fn finish_link_preclones(&self) {
        #[cfg(unix)]
        {
            let share = {
                let mut slot = self
                    .link_preclones
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let prev = self
                    .link_preclone_sessions
                    .load(std::sync::atomic::Ordering::Acquire);
                let next = prev.saturating_sub(1);
                self.link_preclone_sessions
                    .store(next, std::sync::atomic::Ordering::Release);
                if next == 0 { slot.take() } else { None }
            };
            drop(share);
        }
    }

    /// Removes link-entry copies left by installs that ended without
    /// cleaning up (copies an install still holds are kept), and says how
    /// many installs' copies it removed.
    pub fn sweep_link_staging(&self) -> Result<usize, LpmError> {
        #[cfg(unix)]
        {
            super::link_preclone::sweep_abandoned_in_store(self.paths.root())
        }
        #[cfg(not(unix))]
        {
            Ok(0)
        }
    }

    /// Removes abandoned `objects/*.tmp.<16-hex>` staging directories older
    /// than `ABANDONED_TEMP_AGE` (10 minutes) left behind by killed installs.
    /// Returns `(dirs_removed, bytes_freed)`.
    pub fn sweep_abandoned_object_staging(&self) -> Result<(usize, u64), LpmError> {
        const ABANDONED_TEMP_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
        let mut entries = Vec::new();
        for root in [self.paths.objects_root(), self.paths.links_root()] {
            match std::fs::read_dir(&root) {
                Ok(found) => entries.extend(found),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let now = std::time::SystemTime::now();
        let mut removed = 0usize;
        let mut freed_bytes = 0u64;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if !super::fs_util::is_staging_dir_name(&name) {
                continue;
            }
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
                continue;
            }
            let is_abandoned = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .is_some_and(|age| age >= ABANDONED_TEMP_AGE);
            if !is_abandoned {
                continue;
            }
            // Also ensure no immediate child inside the staging directory has
            // been touched more recently than `ABANDONED_TEMP_AGE`.
            let has_recent_child = std::fs::read_dir(&path).ok().is_some_and(|children| {
                children.flatten().any(|child| {
                    std::fs::symlink_metadata(child.path())
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|mtime| now.duration_since(mtime).ok())
                        .is_none_or(|age| age < ABANDONED_TEMP_AGE)
                })
            });
            if has_recent_child {
                continue;
            }
            match lpm_common::remove_path_entry_counting_freed_bytes(&path) {
                Ok(bytes) => {
                    removed = removed.saturating_add(1);
                    freed_bytes = freed_bytes.saturating_add(bytes);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok((removed, freed_bytes))
    }

    #[cfg(unix)]
    fn link_preclones(&self) -> Option<Arc<super::link_preclone::LinkPreclones>> {
        self.link_preclones
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns `true` when a background link-preclone session is currently
    /// active on this store handle.
    pub fn has_active_link_preclones(&self) -> bool {
        #[cfg(unix)]
        {
            self.link_preclones().is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Adopt a precloned copy of `object_dir` (if a background preclone worker
    /// produced one during resolution) into `destination` via rename.
    /// Returns `(adopted, preclone_wait_ns)`.
    pub fn try_adopt_precloned_package_dir(
        &self,
        object_dir: &Path,
        destination: &Path,
    ) -> (bool, u64) {
        #[cfg(unix)]
        {
            let Some(preclones) = self.link_preclones() else {
                return (false, 0);
            };
            if has_local_source_sentinel(object_dir) {
                return (false, 0);
            }
            let (Some(taken), wait_ns) = preclones.take(object_dir) else {
                return (false, 0);
            };
            if taken.place(object_dir, destination).is_some() {
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o755));
                return (true, wait_ns);
            }
            (false, wait_ns)
        }
        #[cfg(not(unix))]
        {
            let _ = (object_dir, destination);
            (false, 0)
        }
    }

    pub fn from_lpm_root_for_version(lpm_root: &LpmRoot, version: StoreVersion) -> Self {
        Self::from_lpm_root_for_version_with_policies(
            lpm_root,
            version,
            object_integrity_policy_from_env(),
            SecurityAnalysisPolicy::Enabled,
        )
    }

    pub fn from_lpm_root_for_version_with_object_integrity_policy(
        lpm_root: &LpmRoot,
        version: StoreVersion,
        object_integrity_policy: ObjectIntegrityPolicy,
    ) -> Self {
        Self::from_lpm_root_for_version_with_policies(
            lpm_root,
            version,
            object_integrity_policy,
            SecurityAnalysisPolicy::Enabled,
        )
    }

    pub fn from_lpm_root_for_version_with_policies(
        lpm_root: &LpmRoot,
        version: StoreVersion,
        object_integrity_policy: ObjectIntegrityPolicy,
        security_analysis_policy: SecurityAnalysisPolicy,
    ) -> Self {
        if version == StoreVersion::V3 {
            Self::from_lpm_root_v3_with_policies(
                lpm_root,
                object_integrity_policy,
                security_analysis_policy,
            )
        } else {
            Self::from_lpm_root_with_policies(
                lpm_root,
                object_integrity_policy,
                security_analysis_policy,
            )
        }
    }

    /// Resolve the v2 store from the given LPM home.
    pub fn from_lpm_root(lpm_root: &LpmRoot) -> Self {
        Self::from_lpm_root_with_object_integrity_policy(
            lpm_root,
            object_integrity_policy_from_env(),
        )
    }

    pub fn from_lpm_root_with_object_integrity_policy(
        lpm_root: &LpmRoot,
        object_integrity_policy: ObjectIntegrityPolicy,
    ) -> Self {
        Self::from_lpm_root_with_policies(
            lpm_root,
            object_integrity_policy,
            SecurityAnalysisPolicy::Enabled,
        )
    }

    /// Create a v2 store with explicit integrity and source-analysis policies.
    pub fn from_lpm_root_with_policies(
        lpm_root: &LpmRoot,
        object_integrity_policy: ObjectIntegrityPolicy,
        security_analysis_policy: SecurityAnalysisPolicy,
    ) -> Self {
        Self {
            paths: StoreV2Paths::from_lpm_root(lpm_root),
            file_cas: None,
            migration_paths: Some(StoreV2Paths::from_lpm_root_v3(lpm_root)),
            object_integrity_policy,
            security_analysis_policy,
            stream_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_object_meta_index_updates: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            cached_object_meta_index: Arc::new(std::sync::Mutex::new(None)),
            warm_index: Arc::new(WarmIndexCell::new()),
            bypass_warm_index: false,
            force_reverify: false,
            readonly_hardlink_objects: false,
            package_import_method: lpm_common::PackageImportMethod::Auto,
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_disabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_skipped: Arc::new(std::sync::RwLock::new(
                std::collections::HashSet::new(),
            )),
            verified_force_sris: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            #[cfg(unix)]
            link_preclones: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(unix)]
            link_preclone_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(unix)]
            link_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            cap_concurrent_link_populates: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename_exdev: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            volume_has_fine_ctime: Arc::new(std::sync::OnceLock::new()),
            #[cfg(windows)]
            windows_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            allow_direct_link_rename: true,
            verified_coordinate: None,
            #[cfg(target_os = "macos")]
            volume_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "macos")]
            store_root_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            objects_links_same_device: Arc::new(std::sync::OnceLock::new()),
            #[cfg(test)]
            object_publish_barriers: None,
            #[cfg(test)]
            copies_link_entries_early_on_any_volume: false,
            #[cfg(test)]
            distrusts_clone_guards: false,
            #[cfg(test)]
            stream_staging_hooks: StreamStagingHooks::default(),
        }
    }

    pub fn from_lpm_root_v3(lpm_root: &LpmRoot) -> Self {
        Self::from_lpm_root_v3_with_policies(
            lpm_root,
            object_integrity_policy_from_env(),
            SecurityAnalysisPolicy::Enabled,
        )
    }

    pub fn from_lpm_root_v3_with_object_integrity_policy(
        lpm_root: &LpmRoot,
        object_integrity_policy: ObjectIntegrityPolicy,
    ) -> Self {
        Self::from_lpm_root_v3_with_policies(
            lpm_root,
            object_integrity_policy,
            SecurityAnalysisPolicy::Enabled,
        )
    }

    pub fn from_lpm_root_v3_with_policies(
        lpm_root: &LpmRoot,
        object_integrity_policy: ObjectIntegrityPolicy,
        security_analysis_policy: SecurityAnalysisPolicy,
    ) -> Self {
        let paths = StoreV2Paths::from_lpm_root_v3(lpm_root);
        let file_cas = Some(FileCas::at(paths.root()));
        Self {
            paths,
            file_cas,
            migration_paths: Some(StoreV2Paths::from_lpm_root(lpm_root)),
            object_integrity_policy,
            security_analysis_policy,
            stream_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_object_meta_index_updates: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            cached_object_meta_index: Arc::new(std::sync::Mutex::new(None)),
            warm_index: Arc::new(WarmIndexCell::new()),
            bypass_warm_index: false,
            force_reverify: false,
            readonly_hardlink_objects: false,
            package_import_method: lpm_common::PackageImportMethod::Auto,
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_disabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_skipped: Arc::new(std::sync::RwLock::new(
                std::collections::HashSet::new(),
            )),
            verified_force_sris: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            #[cfg(unix)]
            link_preclones: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(unix)]
            link_preclone_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(unix)]
            link_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            cap_concurrent_link_populates: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename_exdev: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            volume_has_fine_ctime: Arc::new(std::sync::OnceLock::new()),
            #[cfg(windows)]
            windows_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            allow_direct_link_rename: true,
            verified_coordinate: None,
            #[cfg(target_os = "macos")]
            volume_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "macos")]
            store_root_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            objects_links_same_device: Arc::new(std::sync::OnceLock::new()),
            #[cfg(test)]
            object_publish_barriers: None,
            #[cfg(test)]
            copies_link_entries_early_on_any_volume: false,
            #[cfg(test)]
            distrusts_clone_guards: false,
            #[cfg(test)]
            stream_staging_hooks: StreamStagingHooks::default(),
        }
    }

    /// Mount the store at an arbitrary path (test seam).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self::at_with_object_integrity_policy(root, object_integrity_policy_from_env())
    }

    pub fn at_with_object_integrity_policy(
        root: impl Into<PathBuf>,
        object_integrity_policy: ObjectIntegrityPolicy,
    ) -> Self {
        Self::at_with_policies(
            root,
            object_integrity_policy,
            SecurityAnalysisPolicy::Enabled,
        )
    }

    /// Create a v2 store at a specific path with explicit policies.
    pub fn at_with_policies(
        root: impl Into<PathBuf>,
        object_integrity_policy: ObjectIntegrityPolicy,
        security_analysis_policy: SecurityAnalysisPolicy,
    ) -> Self {
        Self {
            paths: StoreV2Paths::at(root),
            file_cas: None,
            migration_paths: None,
            object_integrity_policy,
            security_analysis_policy,
            stream_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_object_meta_index_updates: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            cached_object_meta_index: Arc::new(std::sync::Mutex::new(None)),
            warm_index: Arc::new(WarmIndexCell::new()),
            bypass_warm_index: false,
            force_reverify: false,
            readonly_hardlink_objects: false,
            package_import_method: lpm_common::PackageImportMethod::Auto,
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_disabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_skipped: Arc::new(std::sync::RwLock::new(
                std::collections::HashSet::new(),
            )),
            verified_force_sris: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            #[cfg(unix)]
            link_preclones: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(unix)]
            link_preclone_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(unix)]
            link_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            cap_concurrent_link_populates: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename_exdev: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            volume_has_fine_ctime: Arc::new(std::sync::OnceLock::new()),
            #[cfg(windows)]
            windows_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            allow_direct_link_rename: true,
            verified_coordinate: None,
            #[cfg(target_os = "macos")]
            volume_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "macos")]
            store_root_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            objects_links_same_device: Arc::new(std::sync::OnceLock::new()),
            #[cfg(test)]
            object_publish_barriers: None,
            #[cfg(test)]
            copies_link_entries_early_on_any_volume: false,
            #[cfg(test)]
            distrusts_clone_guards: false,
            #[cfg(test)]
            stream_staging_hooks: StreamStagingHooks::default(),
        }
    }

    pub fn at_v3(root: impl Into<PathBuf>) -> Self {
        Self::at_v3_with_policies(
            root,
            object_integrity_policy_from_env(),
            SecurityAnalysisPolicy::Enabled,
        )
    }

    pub fn at_v3_with_policies(
        root: impl Into<PathBuf>,
        object_integrity_policy: ObjectIntegrityPolicy,
        security_analysis_policy: SecurityAnalysisPolicy,
    ) -> Self {
        let paths = StoreV2Paths::at(root);
        let file_cas = Some(FileCas::at(paths.root()));
        Self {
            paths,
            file_cas,
            migration_paths: None,
            object_integrity_policy,
            security_analysis_policy,
            stream_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_object_meta_index_updates: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            cached_object_meta_index: Arc::new(std::sync::Mutex::new(None)),
            warm_index: Arc::new(WarmIndexCell::new()),
            bypass_warm_index: false,
            force_reverify: false,
            readonly_hardlink_objects: false,
            package_import_method: lpm_common::PackageImportMethod::Auto,
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_disabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            lazy_readonly_conversion_skipped: Arc::new(std::sync::RwLock::new(
                std::collections::HashSet::new(),
            )),
            verified_force_sris: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            #[cfg(unix)]
            link_preclones: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(unix)]
            link_preclone_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(unix)]
            link_staging_swept: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            cap_concurrent_link_populates: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "linux")]
            linux_direct_link_rename_exdev: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            volume_has_fine_ctime: Arc::new(std::sync::OnceLock::new()),
            #[cfg(windows)]
            windows_direct_link_rename: Arc::new(std::sync::OnceLock::new()),
            allow_direct_link_rename: true,
            verified_coordinate: None,
            #[cfg(target_os = "macos")]
            volume_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(target_os = "macos")]
            store_root_is_apfs: Arc::new(std::sync::OnceLock::new()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            objects_links_same_device: Arc::new(std::sync::OnceLock::new()),
            #[cfg(test)]
            object_publish_barriers: None,
            #[cfg(test)]
            copies_link_entries_early_on_any_volume: false,
            #[cfg(test)]
            distrusts_clone_guards: false,
            #[cfg(test)]
            stream_staging_hooks: StreamStagingHooks::default(),
        }
    }

    #[inline]
    pub fn supports_streamed_object_ingest(&self) -> bool {
        self.file_cas.is_none()
    }

    fn warm_index_lock(&self) -> &std::sync::RwLock<super::warm_index::WarmLinkIndex> {
        self.warm_index.index.get_or_init(|| {
            let mut idx = super::warm_index::WarmLinkIndex::load(self.paths.root());
            let tombstones = std::mem::take(
                &mut *self
                    .warm_index
                    .pending_tombstones
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            if !tombstones.is_empty() {
                idx.apply_pending_removals(&tombstones);
            }
            std::sync::RwLock::new(idx)
        })
    }

    /// Checks each reused link entry against its files instead of the warm
    /// index, and replaces an unshared one that its project's tools changed.
    pub fn with_warm_link_index_bypassed(mut self, bypass: bool) -> Self {
        self.bypass_warm_index = bypass;
        self
    }

    /// Force object extraction to replace existing store objects from verified
    /// tarballs and force link population to deep-verify objects and restage
    /// link entries (`lpm install --force`).
    pub fn with_force_reverify(mut self, force: bool) -> Self {
        if !(self.force_reverify && force) {
            self.verified_force_sris =
                Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        }
        self.force_reverify = force;
        self
    }

    /// Whether this store handle is running under `lpm install --force`.
    #[inline]
    pub fn force_reverify(&self) -> bool {
        self.force_reverify
    }

    /// Enable read-only (`0o444`/`0o555`) object extraction with BLAKE3 tree
    /// digests on Linux and Windows local volumes so project-local virtual
    /// stores can safely hardlink global CAS files without writable shared inodes.
    pub fn with_readonly_hardlink_objects(mut self, enabled: bool) -> Self {
        self.readonly_hardlink_objects = enabled;
        self
    }

    /// Configure the active [`lpm_common::PackageImportMethod`] for object
    /// extraction and materialization on this store handle.
    ///
    /// Keeps virtual-store project-local object optimizations (such as lazy
    /// structural snapshots) enabled under every import method; only read-only
    /// file extraction and hardlink conversion are gated on
    /// `method.allows_hardlinks()`.
    pub fn with_package_import_method(mut self, method: lpm_common::PackageImportMethod) -> Self {
        self.package_import_method = method;
        self.readonly_hardlink_objects = true;
        self
    }

    /// Active [`lpm_common::PackageImportMethod`] configured on this store handle.
    #[inline]
    pub fn package_import_method(&self) -> lpm_common::PackageImportMethod {
        self.package_import_method
    }

    /// Return `(expected_file_count, expected_total_bytes)` recorded at
    /// extraction time for `source_sri`, if present in its `ObjectRecord`.
    pub fn object_completeness_expectations(&self, source_sri: &str) -> Option<(u64, u64)> {
        let canonical = self.paths.object_dir(source_sri).ok()?;
        let record = read_object_record(&canonical)?;
        if record.source_sri != source_sri {
            return None;
        }
        record.expected_file_count.zip(record.expected_total_bytes)
    }

    /// Read materialization, lifecycle, and completeness hints from `source_sri`'s
    /// `ObjectRecord` in a single file read.
    pub fn object_link_hints(&self, source_sri: &str) -> ObjectLinkHints {
        let Ok(canonical) = self.paths.object_dir(source_sri) else {
            return ObjectLinkHints::default();
        };
        let Some(record) = read_object_record(&canonical) else {
            return ObjectLinkHints::default();
        };
        if record.source_sri != source_sri {
            return ObjectLinkHints::default();
        }
        ObjectLinkHints {
            readonly_files: record.readonly_files,
            clean_package_root: record.clean_package_root,
            no_lifecycle_scripts: record.no_lifecycle_scripts,
            expected_completeness: record.expected_file_count.zip(record.expected_total_bytes),
        }
    }

    /// Best-effort eviction of a store object detected as incomplete or
    /// truncated during materialization, so subsequent installs re-download it.
    pub fn evict_damaged_object(&self, source_sri: &str) {
        if let Ok(canonical) = self.paths.object_dir(source_sri) {
            let _ =
                remove_unusable_object_dir(&canonical, "after materialization completeness check");
        }
    }

    /// Resolve the object directory and policy-specific object integrity digest
    /// for `source_sri`, handling both canonical `objects/<sri>` directories
    /// and adopted `links/<key>/node_modules/<pkg>` objects whose metadata
    /// record lives at `objects/.lpm-object-meta/<sri>.json` (with no in-tree
    /// `.lpm-object-integrity` file).
    pub(crate) fn object_integrity_for_sri(
        &self,
        source_sri: &str,
    ) -> Result<(PathBuf, String), LpmError> {
        self.object_integrity_for_sri_with_policy(source_sri, self.object_integrity_policy())
    }

    pub(crate) fn object_integrity_for_sri_with_policy(
        &self,
        source_sri: &str,
        policy: ObjectIntegrityPolicy,
    ) -> Result<(PathBuf, String), LpmError> {
        let canonical_dir = self.paths.object_dir(source_sri)?;
        if super::integrity::is_real_directory(&canonical_dir) {
            let digest =
                super::integrity::object_integrity_for_link(&canonical_dir, source_sri, policy)?;
            return Ok((canonical_dir, digest));
        }
        // Canonical `objects/<sri>` does not exist: check whether it was
        // adopted into `links/<key>/node_modules/<pkg>` with its `ObjectRecord`
        // at `objects/.lpm-object-meta/<sri>.json`.
        if let Some(record) = read_object_record(&canonical_dir)
            && record.source_sri == source_sri
            && let Some(adopted_dir) = resolve_adopted_link_pkg_dir(self.paths.root(), &record)
            && super::integrity::is_real_directory(&adopted_dir)
        {
            let expected_source = source_object_integrity(source_sri);
            if matches!(policy, ObjectIntegrityPolicy::Source) {
                // Under Source policy, the adopted ObjectRecord binds this
                // `source_sri` regardless of whether it was created under
                // Source or Tree policy. Verify `package.json` is still a real
                // file in the adopted tree before returning its source digest.
                let pkg_json = adopted_dir.join("package.json");
                let pkg_ok = std::fs::symlink_metadata(&pkg_json).is_ok_and(|m| {
                    m.file_type().is_file() && !lpm_common::is_symlink_or_junction(&m)
                });
                if !pkg_ok {
                    return Err(LpmError::Store(format!(
                        "virtual-store adopted object at {} is missing package.json",
                        adopted_dir.display()
                    )));
                }
                return Ok((adopted_dir, expected_source));
            }
            if record.object_integrity != expected_source {
                let schema = record.tree_snapshot.content_schema();
                let actual = compute_object_tree_integrities_for_schema(&adopted_dir, schema)?;
                if actual.content == record.object_integrity {
                    return Ok((adopted_dir, record.object_integrity));
                }
                return Err(LpmError::Store(format!(
                    "virtual-store adopted object integrity mismatch at {}: expected {}, actual {}",
                    adopted_dir.display(),
                    record.object_integrity,
                    actual.content
                )));
            }
            return Err(LpmError::Store(format!(
                "virtual-store adopted object at {} lacks a tree integrity baseline for tree policy",
                adopted_dir.display()
            )));
        }
        // Neither canonical directory nor valid adopted record exists: fall
        // through to the canonical path error so diagnostics stay clear.
        let digest =
            super::integrity::object_integrity_for_link(&canonical_dir, source_sri, policy)?;
        Ok((canonical_dir, digest))
    }

    /// Record a layout-content tree snapshot on a patched project-local virtual
    /// store link entry so subsequent warm installs detect any stray or modified
    /// files left by an interrupted patch write.
    pub fn record_patched_link_snapshot(
        &self,
        link_dir: &Path,
        pkg_dir: &Path,
        source_sri: &str,
    ) -> Result<(), LpmError> {
        let (_, expected_source) = self.object_integrity_for_sri(source_sri)?;
        let actual_patched = super::tree_hash::compute_object_tree_integrities(pkg_dir)?;
        super::integrity::write_tree_snapshot_with_layout_content(
            link_dir,
            &expected_source,
            &actual_patched,
        )
    }

    /// The content of the source that the entry at `link_dir` was made from, as
    /// recorded when it was.
    pub fn link_entry_content(link_dir: &Path) -> Option<String> {
        super::integrity::read_link_tree_snapshot(link_dir)
            .map(|snapshot| snapshot.content_integrity)
    }

    /// Record the files that a build left in the entry at `link_dir`. Its source
    /// is `source_sri`, which for a folder names where it is and not what is in
    /// it: then `built_from` tells, and without it nothing is recorded, so that
    /// the next install compares the files.
    pub fn record_built_link_snapshot(
        &self,
        link_dir: &Path,
        pkg_dir: &Path,
        source_sri: &str,
        built_from: Option<&str>,
    ) -> Result<(), LpmError> {
        let (object_dir, current) = self.object_integrity_for_sri(source_sri)?;
        let source = if has_local_source_sentinel(&object_dir) {
            let Some(built_from) = built_from else {
                return Ok(());
            };
            built_from.to_owned()
        } else {
            current
        };
        let built = super::tree_hash::compute_object_tree_integrities(pkg_dir)?;
        super::integrity::write_tree_snapshot_with_layout_content(link_dir, &source, &built)
    }

    /// Verify that a patched project-local virtual store link entry still matches
    /// both its pristine source object and its recorded patched layout snapshot.
    pub fn has_patched_link_snapshot(&self, link_dir: &Path) -> bool {
        super::integrity::read_link_tree_snapshot(link_dir)
            .is_some_and(|snapshot| snapshot.layout_content_integrity.is_some())
    }

    pub fn verify_patched_link_snapshot(
        &self,
        link_dir: &Path,
        pkg_dir: &Path,
        source_sri: &str,
    ) -> bool {
        let Ok((_, expected_source)) = self.object_integrity_for_sri(source_sri) else {
            return false;
        };
        let Some(snapshot) = super::integrity::read_link_tree_snapshot(link_dir) else {
            return false;
        };
        if snapshot.content_integrity != expected_source {
            return false;
        }
        let Some(expected_layout) = snapshot.layout_content_integrity.as_deref() else {
            return false;
        };
        let schema = snapshot.content_schema();
        if super::tree_hash::compute_object_tree_integrities_for_schema(pkg_dir, schema)
            .is_ok_and(|actual| actual.content == expected_layout)
        {
            return true;
        }
        let alt = match schema {
            super::tree_hash::TreeContentSchema::SequentialV1 => {
                super::tree_hash::TreeContentSchema::EntryDigestV2
            }
            super::tree_hash::TreeContentSchema::EntryDigestV2 => {
                super::tree_hash::TreeContentSchema::SequentialV1
            }
        };
        super::tree_hash::compute_object_tree_integrities_for_schema(pkg_dir, alt)
            .is_ok_and(|actual| actual.content == expected_layout)
    }

    /// Verify that an unpatched project-local package directory's tree content
    /// matches the trusted immutable global store object for `source_sri`.
    pub fn verify_project_link_tree_matches_object(
        &self,
        pkg_dir: &Path,
        source_sri: &str,
    ) -> bool {
        if !pkg_dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
        {
            return false;
        }
        let Ok((object_dir, expected)) = self.object_integrity_for_sri(source_sri) else {
            return false;
        };
        if !object_dir.is_dir() {
            return false;
        }
        let canonical_object_dir = self.paths.object_dir(source_sri).ok();
        if expected != super::integrity::source_object_integrity(source_sri) {
            let snapshot_dir = canonical_object_dir.as_deref().unwrap_or(&object_dir);
            let primary_schema = super::integrity::read_object_tree_snapshot(snapshot_dir).map_or(
                super::tree_hash::TreeContentSchema::SequentialV1,
                |snapshot| snapshot.content_schema(),
            );
            if super::tree_hash::compute_object_tree_integrities_for_schema(pkg_dir, primary_schema)
                .is_ok_and(|actual| actual.content == expected)
            {
                return true;
            }
            let alternate_schema = match primary_schema {
                super::tree_hash::TreeContentSchema::SequentialV1 => {
                    super::tree_hash::TreeContentSchema::EntryDigestV2
                }
                super::tree_hash::TreeContentSchema::EntryDigestV2 => {
                    super::tree_hash::TreeContentSchema::SequentialV1
                }
            };
            if super::tree_hash::compute_object_tree_integrities_for_schema(
                pkg_dir,
                alternate_schema,
            )
            .is_ok_and(|actual| actual.content == expected)
            {
                return true;
            }
        }
        // Fallback for detached owner-writable copies (`0o644`/`0o755`) of
        // read-only store objects (`0o444`/`0o555`), Source-policy objects,
        // and/or a validated nested self-named dependency symlink under
        // `<pkg>/node_modules/<self>`.
        trees_match_pristine_object(&object_dir, pkg_dir)
    }
}

fn is_known_lpm_root_sidecar(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            ".integrity"
                | ".lpm-local-source"
                | ".lpm-security.json"
                | ".lpm-tree-snapshot.json"
                | ".lpm-object-integrity"
        )
    )
}

fn is_safe_virtual_store_key_dir(key: &str) -> bool {
    if key.is_empty() || key.starts_with('.') || key.contains('/') || key.contains('\\') {
        return false;
    }
    let mut comps = Path::new(key).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn is_safe_pkg_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.contains('/')
        && !seg.contains('\\')
        && seg != "node_modules"
}

fn is_real_dir(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
}

fn is_valid_pkg_name(name: &str) -> bool {
    match name.split_once('/') {
        None => is_safe_pkg_segment(name) && !name.starts_with('@'),
        Some((scope, pkg)) => {
            scope.starts_with('@')
                && scope.len() > 1
                && is_safe_pkg_segment(scope)
                && is_safe_pkg_segment(pkg)
                && !pkg.starts_with('@')
        }
    }
}

fn is_valid_graph_key_hex(s: &str) -> bool {
    s.len() >= super::GraphKey::SHORT_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn key_dir_matches_pkg_name(key_dir: &str, pkg_name: &str) -> bool {
    let safe = pkg_name.replace(['/', '\\'], "+");
    key_dir
        .strip_prefix(&safe)
        .is_some_and(|rest| rest.starts_with('@'))
}

fn parse_virtual_store_pkg_dir(pkg_dir: &Path) -> Option<(PathBuf, PathBuf, String)> {
    let leaf = pkg_dir.file_name()?.to_str()?;
    if !is_safe_pkg_segment(leaf) || leaf.starts_with('@') {
        return None;
    }
    let parent = pkg_dir.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    let (entry_dir, nm_dir, scope_dir, pkg_name) = if parent_name == "node_modules" {
        (
            parent.parent()?.to_path_buf(),
            parent.to_path_buf(),
            None,
            leaf.to_string(),
        )
    } else if parent_name.starts_with('@')
        && parent_name.len() > 1
        && is_safe_pkg_segment(parent_name)
    {
        let nm = parent.parent()?;
        if nm.file_name()?.to_str()? != "node_modules" {
            return None;
        }
        (
            nm.parent()?.to_path_buf(),
            nm.to_path_buf(),
            Some(parent.to_path_buf()),
            format!("{parent_name}/{leaf}"),
        )
    } else {
        return None;
    };
    let entry_key = entry_dir.file_name()?.to_str()?;
    if !is_safe_virtual_store_key_dir(entry_key) {
        return None;
    }
    let virtual_store_root = entry_dir.parent()?.to_path_buf();
    let dirs_ok = is_real_dir(&virtual_store_root)
        && is_real_dir(&entry_dir)
        && is_real_dir(&nm_dir)
        && scope_dir.as_deref().is_none_or(is_real_dir);
    dirs_ok.then_some((virtual_store_root, entry_dir, pkg_name))
}

fn validate_nested_self_dep_target(
    virtual_store_root: &Path,
    pkg_name: &str,
    expected_target_pkg: &str,
    raw_target: &Path,
) -> Option<String> {
    let expected_depth =
        3 + usize::from(pkg_name.contains('/')) + 1 + usize::from(pkg_name.contains('/'));
    let expected_pkg_parts: Vec<&str> = expected_target_pkg.split('/').collect();

    if !raw_target.is_absolute() {
        let comps: Vec<std::path::Component<'_>> = raw_target.components().collect();
        let expected_len = expected_depth + 2 + expected_pkg_parts.len();
        if comps.len() != expected_len {
            return None;
        }
        if !comps[..expected_depth]
            .iter()
            .all(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        let std::path::Component::Normal(target_key) = comps[expected_depth] else {
            return None;
        };
        let std::path::Component::Normal(nm) = comps[expected_depth + 1] else {
            return None;
        };
        if nm != "node_modules" {
            return None;
        }
        for (comp, expected_part) in comps[expected_depth + 2..].iter().zip(&expected_pkg_parts) {
            let std::path::Component::Normal(seg) = comp else {
                return None;
            };
            if seg.to_str() != Some(*expected_part) {
                return None;
            }
        }
        return target_key.to_str().map(str::to_string);
    }

    #[cfg(windows)]
    {
        let root_canon = virtual_store_root.canonicalize().ok()?;
        let rel = match raw_target.strip_prefix(virtual_store_root) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => {
                let canon_target = raw_target.canonicalize().ok()?;
                canon_target.strip_prefix(&root_canon).ok()?.to_path_buf()
            }
        };
        let comps: Vec<std::path::Component<'_>> = rel.components().collect();
        if comps.len() != 2 + expected_pkg_parts.len() {
            return None;
        }
        let std::path::Component::Normal(target_key) = comps[0] else {
            return None;
        };
        let std::path::Component::Normal(nm) = comps[1] else {
            return None;
        };
        if nm != "node_modules" {
            return None;
        }
        for (comp, expected_part) in comps[2..].iter().zip(&expected_pkg_parts) {
            let std::path::Component::Normal(seg) = comp else {
                return None;
            };
            if seg.to_str() != Some(*expected_part) {
                return None;
            }
        }
        target_key.to_str().map(str::to_string)
    }

    #[cfg(not(windows))]
    {
        let _ = virtual_store_root;
        None
    }
}

struct DeclaredNestedSelfDep {
    virtual_store_root: PathBuf,
    pkg_name: String,
    expected_target_pkg: String,
    expected_target_key: String,
    rel_link: PathBuf,
    rel_target: PathBuf,
    abs_target: PathBuf,
}

fn resolve_declared_nested_self_dep(pkg_dir: &Path) -> Option<DeclaredNestedSelfDep> {
    let (virtual_store_root, entry_dir, pkg_name) = parse_virtual_store_pkg_dir(pkg_dir)?;
    let entry_key = entry_dir.file_name()?.to_str()?;
    let meta = super::LinkMeta::read_from(&entry_dir).ok()?;
    if meta.name != pkg_name
        || meta.graph_key != entry_key
        || !key_dir_matches_pkg_name(entry_key, &pkg_name)
    {
        return None;
    }

    let dep = meta.deps.iter().find(|d| d.local == pkg_name)?;
    if !is_valid_pkg_name(&dep.target_name) || !is_valid_graph_key_hex(&dep.target_graph_key) {
        return None;
    }
    let hex_len = if entry_key
        .rsplit_once('+')
        .is_some_and(|(_, suffix)| suffix.len() == super::GraphKey::LEGACY_SHORT_HEX_LEN)
        && dep.target_graph_key.len() >= super::GraphKey::LEGACY_SHORT_HEX_LEN
    {
        super::GraphKey::LEGACY_SHORT_HEX_LEN
    } else {
        super::GraphKey::SHORT_HEX_LEN
    };
    let safe_target = dep.target_name.replace(['/', '\\'], "+");
    let expected_target_key = format!(
        "{safe_target}@{}+{}",
        dep.target_version,
        &dep.target_graph_key[..hex_len]
    );
    if !is_safe_virtual_store_key_dir(&expected_target_key)
        || !key_dir_matches_pkg_name(&expected_target_key, &dep.target_name)
    {
        return None;
    }

    let target_entry_dir = virtual_store_root.join(&expected_target_key);
    if !is_real_dir(&target_entry_dir) {
        return None;
    }
    let target_nm = target_entry_dir.join("node_modules");
    if !is_real_dir(&target_nm) {
        return None;
    }
    if let Some((scope, _)) = dep.target_name.split_once('/')
        && !is_real_dir(&target_nm.join(scope))
    {
        return None;
    }
    let mut target_pkg_dir = target_nm;
    for part in dep.target_name.split('/') {
        target_pkg_dir.push(part);
    }
    let target_pkg_meta = target_pkg_dir.symlink_metadata().ok()?;
    let target_is_linked_dir =
        super::LinkMeta::read_from(&target_entry_dir).is_ok_and(|m| m.linked_directory);
    let target_pkg_ok = if target_is_linked_dir {
        lpm_common::is_symlink_or_junction(&target_pkg_meta)
    } else {
        target_pkg_meta.is_dir() && !lpm_common::is_symlink_or_junction(&target_pkg_meta)
    };
    if !target_pkg_ok {
        return None;
    }

    let rel_link = if let Some((scope, name)) = pkg_name.split_once('/') {
        PathBuf::from(scope).join(name)
    } else {
        PathBuf::from(&pkg_name)
    };
    let expected_depth = 4 + 2 * usize::from(pkg_name.contains('/'));
    let mut rel_target = PathBuf::new();
    for _ in 0..expected_depth {
        rel_target.push("..");
    }
    rel_target.push(&expected_target_key);
    rel_target.push("node_modules");
    for part in dep.target_name.split('/') {
        rel_target.push(part);
    }

    Some(DeclaredNestedSelfDep {
        virtual_store_root,
        pkg_name,
        expected_target_pkg: dep.target_name.clone(),
        expected_target_key,
        rel_link,
        rel_target,
        abs_target: target_pkg_dir,
    })
}

/// Resolve and validate the declared self-named dependency for `pkg_dir` from
/// its sibling `entry_dir/.lpm-link-meta.json` and the virtual store on disk.
///
/// Returns `Some((rel_link_under_node_modules, rel_target, abs_target))` when
/// valid, without inspecting `<pkg_dir>/node_modules`.
pub fn declared_nested_self_dep_symlink(pkg_dir: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let declared = resolve_declared_nested_self_dep(pkg_dir)?;
    Some((declared.rel_link, declared.rel_target, declared.abs_target))
}

/// Validate that `<pkg_dir>/node_modules` contains ONLY the single expected
/// self-named dependency symlink pointing to the validated virtual-store entry
/// declared in `entry_dir/.lpm-link-meta.json`.
///
/// Returns `Some((rel_link_under_node_modules, raw_symlink_target))` when valid.
pub fn valid_nested_self_dep_symlink(pkg_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let declared = resolve_declared_nested_self_dep(pkg_dir)?;

    let nested_nm = pkg_dir.join("node_modules");
    if !is_real_dir(&nested_nm) {
        return None;
    }

    let mut top_entries = std::fs::read_dir(&nested_nm).ok()?;
    let first = top_entries.next()?.ok()?;
    if top_entries.next().is_some() {
        return None;
    }

    let link_path = if let Some((scope, name)) = declared.pkg_name.split_once('/') {
        if first.file_name().to_str() != Some(scope) {
            return None;
        }
        let scope_dir = first.path();
        if !is_real_dir(&scope_dir) {
            return None;
        }
        let mut scoped_entries = std::fs::read_dir(&scope_dir).ok()?;
        let scoped_first = scoped_entries.next()?.ok()?;
        if scoped_entries.next().is_some() {
            return None;
        }
        if scoped_first.file_name().to_str() != Some(name) {
            return None;
        }
        let link = scoped_first.path();
        let meta = link.symlink_metadata().ok()?;
        if !lpm_common::is_symlink_or_junction(&meta) {
            return None;
        }
        link
    } else {
        if first.file_name().to_str() != Some(declared.pkg_name.as_str()) {
            return None;
        }
        let link = first.path();
        let meta = link.symlink_metadata().ok()?;
        if !lpm_common::is_symlink_or_junction(&meta) {
            return None;
        }
        link
    };

    let raw_target = std::fs::read_link(&link_path).ok()?;
    let target_key = validate_nested_self_dep_target(
        &declared.virtual_store_root,
        &declared.pkg_name,
        &declared.expected_target_pkg,
        &raw_target,
    )?;
    if target_key != declared.expected_target_key {
        return None;
    }
    Some((declared.rel_link, raw_target))
}

fn files_have_identical_bytes(left: &Path, right: &Path) -> bool {
    use std::io::Read as _;
    let (Ok(mut lf), Ok(mut rf)) = (std::fs::File::open(left), std::fs::File::open(right)) else {
        return false;
    };
    let mut lbuf = [0u8; 64 * 1024];
    let mut rbuf = [0u8; 64 * 1024];
    loop {
        let Ok(ln) = lf.read(&mut lbuf) else {
            return false;
        };
        if ln == 0 {
            let Ok(rn) = rf.read(&mut rbuf[..1]) else {
                return false;
            };
            return rn == 0;
        }
        let mut filled = 0usize;
        while filled < ln {
            match rf.read(&mut rbuf[filled..ln]) {
                Ok(0) => return false,
                Ok(n) => filled += n,
                Err(_) => return false,
            }
        }
        if lbuf[..ln] != rbuf[..ln] {
            return false;
        }
    }
}

fn trees_match_pristine_object(object_dir: &Path, pkg_dir: &Path) -> bool {
    let allow_nested_self_nm = object_dir.join("node_modules").symlink_metadata().is_err()
        && pkg_dir.join("node_modules").symlink_metadata().is_ok()
        && valid_nested_self_dep_symlink(pkg_dir).is_some();

    fn walk(obj: &Path, live: &Path, is_root: bool, allow_nested_self_nm: bool) -> bool {
        let Ok(obj_entries) = std::fs::read_dir(obj) else {
            return false;
        };
        let Ok(live_entries) = std::fs::read_dir(live) else {
            return false;
        };
        let mut obj_map = std::collections::BTreeMap::new();
        for entry in obj_entries {
            let Ok(entry) = entry else { return false };
            let name = entry.file_name();
            if is_root
                && (super::tree_hash::is_object_metadata_sidecar_file_name(&name)
                    || is_known_lpm_root_sidecar(&name))
            {
                continue;
            }
            obj_map.insert(name, entry.path());
        }
        let mut live_map = std::collections::BTreeMap::new();
        for entry in live_entries {
            let Ok(entry) = entry else { return false };
            let name = entry.file_name();
            if is_root
                && (is_known_lpm_root_sidecar(&name)
                    || (allow_nested_self_nm && name == "node_modules"))
            {
                continue;
            }
            live_map.insert(name, entry.path());
        }
        if obj_map.len() != live_map.len() {
            return false;
        }
        for (name, obj_path) in obj_map {
            let Some(live_path) = live_map.get(&name) else {
                return false;
            };
            let (Ok(om), Ok(lm)) = (obj_path.symlink_metadata(), live_path.symlink_metadata())
            else {
                return false;
            };
            let om_link = lpm_common::is_symlink_or_junction(&om);
            let lm_link = lpm_common::is_symlink_or_junction(&lm);
            if om_link || lm_link {
                if !om_link || !lm_link {
                    return false;
                }
                if std::fs::read_link(&obj_path).ok() != std::fs::read_link(live_path).ok() {
                    return false;
                }
            } else if om.is_dir() && lm.is_dir() {
                if !walk(&obj_path, live_path, false, false) {
                    return false;
                }
            } else if om.is_file() && lm.is_file() {
                if om.len() != lm.len() {
                    return false;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let obj_mode = om.permissions().mode() & 0o7777;
                    let live_mode = lm.permissions().mode() & 0o7777;
                    if live_mode != obj_mode && live_mode != (obj_mode | 0o200) {
                        return false;
                    }
                    if om.dev() == lm.dev() && om.ino() == lm.ino() {
                        continue;
                    }
                }
                #[cfg(windows)]
                {
                    if let (Ok(obj_id), Ok(pkg_id)) = (
                        lpm_common::FileIdentity::from_path_nofollow(&obj_path),
                        lpm_common::FileIdentity::from_path_nofollow(live_path),
                    ) && obj_id.file_id != 0
                        && obj_id == pkg_id
                    {
                        continue;
                    }
                }
                if !files_have_identical_bytes(&obj_path, live_path) {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    }
    walk(object_dir, pkg_dir, true, allow_nested_self_nm)
}

#[cfg(target_os = "linux")]
fn tree_is_readonly_object(tree_dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    fn walk(dir: &Path, is_root: bool, saw_regular_file: &mut bool) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            if is_root
                && super::tree_hash::is_object_metadata_name_ignoring_case(&entry.file_name())
            {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return false;
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if !walk(&path, false, saw_regular_file) {
                    return false;
                }
            } else if file_type.is_file() {
                if (meta.mode() & 0o222) != 0 {
                    return false;
                }
                *saw_regular_file = true;
            }
        }
        true
    }

    let mut saw_regular_file = false;
    walk(tree_dir, true, &mut saw_regular_file) && saw_regular_file
}

impl Store {
    /// Deep-verify an existing store object (or adopted object) under `source_sri`
    /// once per `--force` store handle, holding the per-SRI move/adopt read locks.
    pub fn verify_object_for_force_reverify(&self, source_sri: &str) -> Result<(), LpmError> {
        if !self.force_reverify || self.is_force_verified_sri(source_sri) {
            return Ok(());
        }
        let object_dir = self.paths.object_dir(source_sri)?;
        if has_local_source_sentinel(&object_dir) {
            self.note_force_verified_sri(source_sri);
            return Ok(());
        }
        let _move_read_guard = self
            .object_move_lock(source_sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _adopt_wait_lock = if self.file_cas.is_none() {
            self.acquire_object_adopt_read_lock_or_readonly(source_sri)?
        } else {
            None
        };
        if self.is_force_verified_sri(source_sri) {
            return Ok(());
        }
        let relative = self.paths.relative_object_path(source_sri)?;
        if let Some(segment) = relative.strip_prefix("objects/") {
            let outcome = if super::integrity::is_real_directory(&object_dir) {
                Some(self.verify_object_dir_deep(&object_dir, segment)?)
            } else if has_object_record(&object_dir) {
                Some(self.verify_adopted_object_deep(segment)?)
            } else {
                None
            };
            if let Some(issue) = outcome.and_then(|o| o.issue) {
                return Err(LpmError::Store(format!(
                    "{issue} (re-run `lpm install --force` online to re-fetch)"
                )));
            }
            self.note_force_verified_sri(source_sri);
        }
        Ok(())
    }

    fn note_force_verified_sri(&self, sri: &str) {
        if self.force_reverify {
            self.verified_force_sris
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(sri.to_owned());
        }
    }

    fn is_force_verified_sri(&self, sri: &str) -> bool {
        self.verified_force_sris
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(sri)
    }

    fn warm_index_allowed(&self) -> bool {
        if !cfg!(any(unix, windows)) || self.bypass_warm_index {
            return false;
        }
        #[cfg(test)]
        if self.distrusts_clone_guards {
            return false;
        }
        self.file_cas.is_none()
            && self.object_integrity_policy == ObjectIntegrityPolicy::Source
            && !self.security_analysis_policy.is_enabled()
            && !clone_guards_distrusted()
    }

    #[inline]
    pub fn warm_link_index_enabled(&self) -> bool {
        self.warm_index_allowed()
            && self
                .warm_index_lock()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_enabled()
    }

    /// True when the warm index is allowed, enabled, and currently has at least
    /// one persisted record (avoiding work on cold empty stores).
    #[inline]
    pub fn warm_link_index_has_entries(&self) -> bool {
        self.warm_index_allowed()
            && !self
                .warm_index_lock()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
    }

    /// Fast pre-check before callers allocate/collect dependency link lists.
    #[inline]
    pub fn has_warm_link_candidate(&self, key: &GraphKey) -> bool {
        if !self.warm_index_allowed() {
            return false;
        }
        let digest = super::warm_index::key_digest(key);
        self.warm_index_lock()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&digest)
    }

    /// Fast metadata-only warm lookup for a sealed `Source`-policy link entry
    /// on Unix (with source analysis disabled).
    ///
    /// Returns `Some((link_dir, pkg_dir))` when the on-disk `WarmLinkIndex` has
    /// a matching non-racy scriptless entry whose `pkg_dir`, `package.json`,
    /// `.lpm-link-meta.json`, and dependency parent directory stamps all match,
    /// and whose backing `objects/<sri>` directory still exists. Refreshes
    /// `.lpm-link-meta.json` mtime once per `LINK_TOUCH_COOLDOWN` window.
    pub fn try_warm_link_hit(
        &self,
        key: &GraphKey,
        source_sri: &str,
        deps: &[DepLink],
    ) -> Option<(PathBuf, PathBuf)> {
        if key.is_unshared() || !self.warm_index_allowed() {
            return None;
        }
        let key_digest = super::warm_index::key_digest(key);
        let record = self
            .warm_index_lock()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key_digest)?;
        if record.source_sri_hash != super::warm_index::hash_source_sri(source_sri) {
            return None;
        }
        if record.deps_hash != super::warm_index::hash_deps(deps) {
            return None;
        }
        let final_dir = self.paths.link_dir(key);
        let (lock_path, existing_read_lock) = self
            .try_acquire_existing_build_entry_read_lock(&key.digest_hex())
            .ok()?;
        let lock_held = matches!(existing_read_lock, ExistingBuildEntryReadLock::Held(_));
        let read_only_fs = matches!(
            existing_read_lock,
            ExistingBuildEntryReadLock::ReadOnlyFilesystem
        );
        // Ensure the links tier is hardened and `links/<key>` itself is a real
        // directory (not symlink-substituted). On Unix, open `final_dir` once
        // with `O_DIRECTORY | O_NOFOLLOW` to both validate it and stat child
        // entries via `fstatat` without re-walking the full store path.
        if harden_tier_of(&final_dir, "links").is_err() {
            return None;
        }
        #[cfg(unix)]
        let final_dir_fd = super::warm_index::open_real_dir_fd(&final_dir)?;
        #[cfg(not(unix))]
        let initial_final_dir_stamp = super::warm_index::FileStamp::from_dir_path(&final_dir)?;
        // Keep `objects/<sri>` tier hardening and existence invariant intact so
        // missing/incomplete objects are re-fetched instead of breaking `--offline`.
        // On direct-rename Linux filesystems, an object may have been atomically
        // adopted into its first `links/<key>/node_modules/<pkg>` directory; for
        // self-adopted entries `WarmLinkRecord` pins `object_record_stamp` so
        // validation takes a single `lstat` with zero opens and zero JSON parses.
        let object_dir = self.paths.object_dir(source_sri).ok()?;
        let _move_read_guard = self
            .object_move_lock(source_sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if harden_tier_of(&object_dir, "objects").is_err() {
            return None;
        }
        if super::integrity::has_local_source_sentinel(&object_dir) {
            return None;
        }
        match std::fs::symlink_metadata(&object_dir) {
            Ok(obj_meta) => {
                if lpm_common::is_symlink_or_junction(&obj_meta) || !obj_meta.is_dir() {
                    return None;
                }
                let obj_pkg_meta =
                    std::fs::symlink_metadata(object_dir.join("package.json")).ok()?;
                if lpm_common::is_symlink_or_junction(&obj_pkg_meta) || !obj_pkg_meta.is_file() {
                    return None;
                }
                if !super::integrity::object_has_identity_no_symlink(&object_dir) {
                    return None;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if record.is_self_adopted() {
                    let record_path = super::object_record::object_record_path(&object_dir).ok()?;
                    if !super::integrity::parent_is_real_dir(&record_path) {
                        return None;
                    }
                    let observed_rec = super::warm_index::FileStamp::from_file_path(&record_path)?;
                    if observed_rec != record.object_record_stamp {
                        return None;
                    }
                } else {
                    let obj_rec = super::object_record::read_object_record(&object_dir)?;
                    if obj_rec.source_sri != source_sri {
                        return None;
                    }
                    super::object_record::resolve_adopted_link_pkg_dir(
                        self.paths.root(),
                        &obj_rec,
                    )?;
                }
            }
            Err(_) => return None,
        }

        let pkg_dir = link_entry_package_dir(&final_dir, key);
        let sidecar_path = final_dir.join(LINK_META_FILENAME);
        #[cfg(unix)]
        let (
            observed_dir,
            observed_pkg,
            observed_sidecar,
            observed_snapshot,
            dep_dirs_fp,
            dep_dirs_max_change,
            dep_dirs_max_ctime,
        ) = {
            use std::os::fd::AsRawFd as _;
            let fd = final_dir_fd.as_raw_fd();
            let mut rel =
                String::with_capacity(LINK_NODE_MODULES.len() + 1 + key.name().len() + 14);
            rel.push_str(LINK_NODE_MODULES);
            rel.push('/');
            rel.push_str(key.name());
            let observed_dir = super::warm_index::fstatat_rel_dir_stamp(fd, &rel)?;
            if observed_dir != record.pkg_dir_stamp {
                return None;
            }
            rel.push_str("/package.json");
            let observed_pkg = super::warm_index::fstatat_rel_file_stamp(fd, &rel)?;
            if observed_pkg != record.pkg_json_stamp {
                return None;
            }
            let observed_sidecar =
                super::warm_index::fstatat_rel_file_stamp(fd, LINK_META_FILENAME)?;
            if observed_sidecar != record.sidecar_stamp {
                return None;
            }
            let observed_snapshot = if record.is_embedded_snapshot() {
                if record.snapshot_stamp != super::warm_index::FileStamp::ZERO {
                    return None;
                }
                super::warm_index::FileStamp::ZERO
            } else {
                let stamp = super::warm_index::fstatat_rel_file_stamp(
                    fd,
                    super::integrity::TREE_SNAPSHOT_FILENAME,
                )?;
                if stamp != record.snapshot_stamp {
                    return None;
                }
                stamp
            };
            let (dep_dirs_fp, dep_dirs_max_change, dep_dirs_max_ctime) =
                super::warm_index::compute_dep_dirs_fingerprint_with_fd(fd, key, deps)?;
            (
                observed_dir,
                observed_pkg,
                observed_sidecar,
                observed_snapshot,
                dep_dirs_fp,
                dep_dirs_max_change,
                dep_dirs_max_ctime,
            )
        };
        #[cfg(not(unix))]
        let (
            observed_dir,
            observed_pkg,
            observed_sidecar,
            observed_snapshot,
            dep_dirs_fp,
            dep_dirs_max_change,
            dep_dirs_max_ctime,
        ) = {
            let observed_dir = super::warm_index::FileStamp::from_dir_path(&pkg_dir)?;
            if observed_dir != record.pkg_dir_stamp {
                return None;
            }
            let pkg_json = pkg_dir.join("package.json");
            let observed_pkg = super::warm_index::FileStamp::from_file_path(&pkg_json)?;
            if observed_pkg != record.pkg_json_stamp {
                return None;
            }
            let observed_sidecar = super::warm_index::FileStamp::from_file_path(&sidecar_path)?;
            if observed_sidecar != record.sidecar_stamp {
                return None;
            }
            let observed_snapshot = if record.is_embedded_snapshot() {
                if record.snapshot_stamp != super::warm_index::FileStamp::ZERO {
                    return None;
                }
                super::warm_index::FileStamp::ZERO
            } else {
                let snapshot_path = final_dir.join(super::integrity::TREE_SNAPSHOT_FILENAME);
                let stamp = super::warm_index::FileStamp::from_file_path(&snapshot_path)?;
                if stamp != record.snapshot_stamp {
                    return None;
                }
                stamp
            };
            let (dep_dirs_fp, dep_dirs_max_change, dep_dirs_max_ctime) =
                super::warm_index::compute_dep_dirs_fingerprint(&final_dir, key, deps)?;
            (
                observed_dir,
                observed_pkg,
                observed_sidecar,
                observed_snapshot,
                dep_dirs_fp,
                dep_dirs_max_change,
                dep_dirs_max_ctime,
            )
        };
        let _ = (
            observed_dir,
            observed_pkg,
            observed_sidecar,
            observed_snapshot,
        );
        if dep_dirs_fp != record.dep_dirs_fingerprint {
            return None;
        }
        let now_nanos = super::warm_index::now_unix_nanos();
        if !record.is_non_racy_at_lookup(
            dep_dirs_max_change,
            dep_dirs_max_ctime,
            now_nanos,
            self.clone_trust().guard,
        ) {
            return None;
        }
        if !lock_held && !read_only_fs && lock_path.exists() {
            return None;
        }
        // Verify `final_dir` was not renamed aside and replaced after we opened
        // `final_dir_fd` (which would otherwise validate the obsolete directory
        // while returning paths pointing at the replacement).
        #[cfg(unix)]
        #[allow(clippy::unnecessary_cast)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::MetadataExt as _;
            let mut fd_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `final_dir_fd` is a valid open fd and `fd_stat` is writable.
            if unsafe { libc::fstat(final_dir_fd.as_raw_fd(), fd_stat.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: `fstat` succeeded and initialized `fd_stat`.
            let fd_stat = unsafe { fd_stat.assume_init() };
            let live_meta = std::fs::symlink_metadata(&final_dir).ok()?;
            if !live_meta.is_dir()
                || lpm_common::is_symlink_or_junction(&live_meta)
                || live_meta.dev() != fd_stat.st_dev as u64
                || live_meta.ino() != fd_stat.st_ino as u64
            {
                return None;
            }
        }
        #[cfg(not(unix))]
        {
            let live_dir = super::warm_index::FileStamp::from_dir_path(&final_dir)?;
            if live_dir.dev != initial_final_dir_stamp.dev
                || live_dir.ino_u128() != initial_final_dir_stamp.ino_u128()
            {
                return None;
            }
        }

        // Preserve `cache prune --max-age` LRU tracking on warm hits while
        // keeping the stored sidecar stamp in sync with the touched file.
        // Only update the cached stamp if the touched sidecar still has the
        // exact same `(dev, ino, size)` we validated above; if a concurrent
        // writer atomically replaced the sidecar, return a safe miss instead.
        if should_touch_sidecar(record.sidecar_mtime())
            && LinkMeta::touch_on_disk(&sidecar_path).is_ok()
            && let Some(new_stamp) = super::warm_index::FileStamp::from_file_path(&sidecar_path)
        {
            if new_stamp.dev != record.sidecar_stamp.dev
                || new_stamp.ino_u128() != record.sidecar_stamp.ino_u128()
                || new_stamp.size != record.sidecar_stamp.size
            {
                return None;
            }
            let mut updated = record;
            updated.sidecar_stamp = new_stamp;
            self.warm_index_lock()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .update_existing(key_digest, record, updated);
        }

        self.warm_index
            .scriptless_pkg_dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(pkg_dir.clone());
        Some((final_dir, pkg_dir))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_warm_link_entry(
        &self,
        key: &GraphKey,
        final_dir: &Path,
        source_sri: &str,
        deps: &[DepLink],
        freshly_populated: bool,
        known_scriptless: bool,
        adopted_precheck: Option<&AdoptedPrecheck>,
        lock_held: bool,
    ) {
        if key.is_unshared() || !self.warm_link_index_enabled() {
            return;
        }
        let pkg_dir = link_entry_package_dir(final_dir, key);
        if !freshly_populated && pkg_dir.join(LINK_BUILD_MARKER).symlink_metadata().is_ok() {
            return;
        }
        let already_known_scriptless = known_scriptless
            || self
                .warm_index
                .scriptless_pkg_dirs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&pkg_dir);

        if freshly_populated {
            if known_scriptless {
                self.warm_index
                    .scriptless_pkg_dirs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(pkg_dir);
            } else if !already_known_scriptless
                && let Some((true, _)) =
                    super::warm_index::inspect_package_manifest_is_scriptless(&pkg_dir)
            {
                self.warm_index
                    .scriptless_pkg_dirs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(pkg_dir);
            }
            return;
        }

        // Check directory timestamp early: entries populated inside the 2s
        // racily-clean window can never be persisted yet, so check before
        // sidecar/snapshot stats and dependency-dir fingerprinting (and skip
        // re-reading package.json when already recorded as scriptless in this
        // shared Store).
        let Some(pkg_dir_stamp) = super::warm_index::FileStamp::from_dir_path(&pkg_dir) else {
            return;
        };
        let (captured_at_secs, captured_at_nanos) = super::warm_index::now_unix_parts();
        let captured_total =
            i128::from(captured_at_secs) * 1_000_000_000 + i128::from(captured_at_nanos);
        let dir_is_non_racy = super::warm_index::is_capture_non_racy(
            captured_total,
            pkg_dir_stamp.latest_change_nanos(),
        );

        if !dir_is_non_racy {
            if !already_known_scriptless
                && let Some((true, _)) =
                    super::warm_index::inspect_package_manifest_is_scriptless(&pkg_dir)
            {
                self.warm_index
                    .scriptless_pkg_dirs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(pkg_dir);
            }
            return;
        }

        let Some((is_scriptless, pkg_json_stamp)) =
            super::warm_index::inspect_package_manifest_is_scriptless(&pkg_dir)
        else {
            return;
        };
        if !is_scriptless {
            return;
        }
        if !already_known_scriptless {
            self.warm_index
                .scriptless_pkg_dirs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(pkg_dir);
        }
        if !super::warm_index::is_capture_non_racy(
            captured_total,
            pkg_json_stamp.latest_change_nanos(),
        ) {
            return;
        }

        let sidecar_path = final_dir.join(LINK_META_FILENAME);
        let Some(sidecar_stamp) = super::warm_index::FileStamp::from_file_path(&sidecar_path)
        else {
            return;
        };
        // Match `read_link_tree_snapshot` / `link_entry_is_reusable` precedence:
        // embedded `tree_snapshot` in `.lpm-link-meta.json` is authoritative
        // over any leftover standalone `.lpm-tree-snapshot.json`.
        let Ok(header) = super::link_meta::LinkMetaHeader::read_from(final_dir) else {
            return;
        };
        let (snapshot_stamp, embedded_snapshot_flag) = if let Some(snap) = header.tree_snapshot {
            if snap.layout_content_integrity.is_some() || snap.shallow_guard().is_none() {
                return;
            }
            (
                super::warm_index::FileStamp::ZERO,
                super::warm_index::FLAG_EMBEDDED_SNAPSHOT,
            )
        } else {
            let snapshot_path = final_dir.join(super::integrity::TREE_SNAPSHOT_FILENAME);
            let Some(stamp) = super::warm_index::FileStamp::from_file_path(&snapshot_path) else {
                return;
            };
            let has_guarded_standalone = read_tree_snapshot(final_dir).is_some_and(|snap| {
                snap.layout_content_integrity.is_none() && snap.shallow_guard().is_some()
            });
            if !has_guarded_standalone {
                return;
            }
            (stamp, 0u8)
        };
        let Some((dep_dirs_fingerprint, dep_dirs_max_change, _)) =
            super::warm_index::compute_dep_dirs_fingerprint(final_dir, key, deps)
        else {
            return;
        };

        let (self_adopted_flag, object_record_stamp) = if let Some(precheck) = adopted_precheck
            && precheck.source_sri == source_sri
            && let Ok(object_dir) = self.paths.object_dir(source_sri)
            && !super::integrity::is_real_directory(&object_dir)
            && super::integrity::parent_is_real_dir(&precheck.record_path)
            && let Some(rec_stamp) =
                super::warm_index::FileStamp::from_file_path(&precheck.record_path)
            && rec_stamp == precheck.record_stamp
        {
            (super::warm_index::FLAG_SELF_ADOPTED, rec_stamp)
        } else if let Ok(object_dir) = self.paths.object_dir(source_sri)
            && !super::integrity::is_real_directory(&object_dir)
            && let Some(obj_rec) = super::object_record::read_object_record(&object_dir)
            && obj_rec.source_sri == source_sri
            && super::object_record::resolve_adopted_link_details(self.paths.root(), &obj_rec)
                .is_some_and(|(_, link_dir, _, _)| link_dir == final_dir)
            && let Ok(rec_path) = super::object_record::object_record_path(&object_dir)
            && super::integrity::parent_is_real_dir(&rec_path)
            && let Some(rec_stamp) = super::warm_index::FileStamp::from_file_path(&rec_path)
        {
            (super::warm_index::FLAG_SELF_ADOPTED, rec_stamp)
        } else {
            (0, super::warm_index::FileStamp::ZERO)
        };
        let flags = self_adopted_flag | embedded_snapshot_flag;

        // Exclude `sidecar_stamp` and `snapshot_stamp` from the racily-clean
        // content window because `reused_link_entry` and shallow-guard refresh
        // atomically update them on reuse (atomic rename changes their inode).
        let mut max_change = pkg_json_stamp
            .latest_change_nanos()
            .max(pkg_dir_stamp.latest_change_nanos())
            .max(dep_dirs_max_change);
        if flags & super::warm_index::FLAG_SELF_ADOPTED != 0 {
            max_change = max_change.max(object_record_stamp.latest_change_nanos());
        }
        // Never persist a record captured inside the racily-clean window; a
        // subsequent slow-path reuse after the window will record it safely.
        if !super::warm_index::is_capture_non_racy(captured_total, max_change) {
            return;
        }
        // If this capture ran unlocked, bail out if a concurrent writer created
        // the per-entry build lock while we were reading stamps.
        if !lock_held
            && self
                .paths
                .build_entry_lock_path(&key.digest_hex())
                .is_ok_and(|lock_path| lock_path.symlink_metadata().is_ok())
        {
            return;
        }

        let record = super::warm_index::WarmLinkRecord {
            source_sri_hash: super::warm_index::hash_source_sri(source_sri),
            deps_hash: super::warm_index::hash_deps(deps),
            dep_dirs_fingerprint,
            pkg_json_stamp,
            pkg_dir_stamp,
            sidecar_stamp,
            snapshot_stamp,
            object_record_stamp,
            captured_at_secs,
            captured_at_nanos,
            flags,
        };
        self.warm_index_lock()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(super::warm_index::key_digest(key), record);
    }

    /// Queue a freshly published scriptless Source-policy link entry for
    /// end-of-install `warm-link-index.bin` persistence.
    ///
    /// MUST be called while the caller still holds `build_entry_lock` on `key`
    /// so the publication stamps captured here reflect the exact verified state
    /// published to `final_dir`. At `flush_warm_link_index()`, every recorded
    /// stamp and dependency fingerprint is re-checked and must match identically.
    #[allow(clippy::too_many_arguments)]
    fn queue_cold_warm_link_entry(
        &self,
        key: &Arc<GraphKey>,
        final_dir: &Path,
        source_sri: &str,
        deps: &[DepLink],
        known_scriptless: bool,
        self_adopted: bool,
        embedded_snapshot: bool,
    ) {
        if key.is_unshared() || !self.warm_link_index_enabled() {
            return;
        }
        let pkg_dir = link_entry_package_dir(final_dir, key);
        let is_scriptless = if known_scriptless {
            self.warm_index
                .scriptless_pkg_dirs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(pkg_dir);
            true
        } else if self
            .warm_index
            .scriptless_pkg_dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&pkg_dir)
        {
            true
        } else if super::warm_index::inspect_package_manifest_is_scriptless(&pkg_dir)
            .is_some_and(|(scriptless, _)| scriptless)
        {
            self.warm_index
                .scriptless_pkg_dirs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(pkg_dir);
            true
        } else {
            false
        };
        if !is_scriptless {
            return;
        }
        let Some((
            pkg_dir_stamp,
            pkg_json_stamp,
            sidecar_stamp,
            snapshot_stamp,
            dep_dirs_fingerprint,
            _,
            _,
        )) = Self::stat_cold_warm_link_entry(final_dir, key, deps, embedded_snapshot)
        else {
            return;
        };
        let (effective_self_adopted, object_record_stamp) = if self_adopted {
            let Ok(object_dir) = self.paths.object_dir(source_sri) else {
                return;
            };
            if super::integrity::is_real_directory(&object_dir) {
                (false, super::warm_index::FileStamp::ZERO)
            } else {
                let Ok(rec_path) = super::object_record::object_record_path(&object_dir) else {
                    return;
                };
                if !super::integrity::parent_is_real_dir(&rec_path) {
                    return;
                }
                let Some(rec_stamp) = super::warm_index::FileStamp::from_file_path(&rec_path)
                else {
                    return;
                };
                (true, rec_stamp)
            }
        } else {
            (false, super::warm_index::FileStamp::ZERO)
        };
        self.warm_index
            .pending_cold_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                super::warm_index::key_digest(key),
                PendingColdWarmEntry {
                    key: Arc::clone(key),
                    final_dir: final_dir.to_path_buf(),
                    source_sri: source_sri.to_owned(),
                    deps: deps.to_vec(),
                    self_adopted: effective_self_adopted,
                    embedded_snapshot,
                    pkg_dir_stamp,
                    pkg_json_stamp,
                    sidecar_stamp,
                    snapshot_stamp,
                    dep_dirs_fingerprint,
                    object_record_stamp,
                },
            );
    }

    #[allow(clippy::type_complexity)]
    fn stat_cold_warm_link_entry(
        final_dir: &Path,
        key: &GraphKey,
        deps: &[DepLink],
        embedded_snapshot: bool,
    ) -> Option<(
        super::warm_index::FileStamp,
        super::warm_index::FileStamp,
        super::warm_index::FileStamp,
        super::warm_index::FileStamp,
        [u8; 16],
        i128,
        i128,
    )> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            let final_dir_fd = super::warm_index::open_real_dir_fd(final_dir)?;
            let fd = final_dir_fd.as_raw_fd();
            let mut rel =
                String::with_capacity(LINK_NODE_MODULES.len() + 1 + key.name().len() + 14);
            rel.push_str(LINK_NODE_MODULES);
            rel.push('/');
            rel.push_str(key.name());
            let pkg_dir_stamp = super::warm_index::fstatat_rel_dir_stamp(fd, &rel)?;
            let base_len = rel.len();
            rel.push('/');
            rel.push_str(LINK_BUILD_MARKER);
            if super::warm_index::fstatat_rel_exists(fd, &rel) {
                return None;
            }
            rel.truncate(base_len);
            rel.push_str("/package.json");
            let pkg_json_stamp = super::warm_index::fstatat_rel_file_stamp(fd, &rel)?;
            let sidecar_stamp = super::warm_index::fstatat_rel_file_stamp(fd, LINK_META_FILENAME)?;
            let snapshot_stamp = if embedded_snapshot {
                super::warm_index::FileStamp::ZERO
            } else {
                super::warm_index::fstatat_rel_file_stamp(
                    fd,
                    super::integrity::TREE_SNAPSHOT_FILENAME,
                )?
            };
            let (dep_dirs_fp, dep_dirs_max_change, dep_dirs_max_ctime) =
                super::warm_index::compute_dep_dirs_fingerprint_with_fd(fd, key, deps)?;
            Some((
                pkg_dir_stamp,
                pkg_json_stamp,
                sidecar_stamp,
                snapshot_stamp,
                dep_dirs_fp,
                dep_dirs_max_change,
                dep_dirs_max_ctime,
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = super::warm_index::FileStamp::from_dir_path(final_dir)?;
            let pkg_dir = link_entry_package_dir(final_dir, key);
            if pkg_dir.join(LINK_BUILD_MARKER).symlink_metadata().is_ok() {
                return None;
            }
            let pkg_dir_stamp = super::warm_index::FileStamp::from_dir_path(&pkg_dir)?;
            let pkg_json_stamp =
                super::warm_index::FileStamp::from_file_path(&pkg_dir.join("package.json"))?;
            let sidecar_stamp =
                super::warm_index::FileStamp::from_file_path(&final_dir.join(LINK_META_FILENAME))?;
            let snapshot_stamp = if embedded_snapshot {
                super::warm_index::FileStamp::ZERO
            } else {
                super::warm_index::FileStamp::from_file_path(
                    &final_dir.join(super::integrity::TREE_SNAPSHOT_FILENAME),
                )?
            };
            let (dep_dirs_fp, dep_dirs_max_change, dep_dirs_max_ctime) =
                super::warm_index::compute_dep_dirs_fingerprint(final_dir, key, deps)?;
            Some((
                pkg_dir_stamp,
                pkg_json_stamp,
                sidecar_stamp,
                snapshot_stamp,
                dep_dirs_fp,
                dep_dirs_max_change,
                dep_dirs_max_ctime,
            ))
        }
    }

    fn capture_cold_warm_link_record(
        &self,
        entry: &PendingColdWarmEntry,
        fine_ctime_trusted: bool,
    ) -> Option<([u8; 32], super::warm_index::WarmLinkRecord)> {
        let final_dir = &entry.final_dir;
        let key = &entry.key;
        let (
            pkg_dir_stamp,
            pkg_json_stamp,
            sidecar_stamp,
            snapshot_stamp,
            dep_dirs_fingerprint,
            dep_dirs_max_change,
            dep_dirs_max_ctime,
        ) = Self::stat_cold_warm_link_entry(final_dir, key, &entry.deps, entry.embedded_snapshot)?;

        // Require every publication-time stamp and dependency fingerprint to
        // remain unchanged between publication (under `build_entry_lock`) and
        // flush so a concurrent mutation or snapshot invalidation can never be
        // certified into `warm-link-index.bin`.
        if pkg_dir_stamp != entry.pkg_dir_stamp
            || pkg_json_stamp != entry.pkg_json_stamp
            || sidecar_stamp != entry.sidecar_stamp
            || snapshot_stamp != entry.snapshot_stamp
            || dep_dirs_fingerprint != entry.dep_dirs_fingerprint
        {
            return None;
        }
        let embedded_flag = if entry.embedded_snapshot {
            super::warm_index::FLAG_EMBEDDED_SNAPSHOT
        } else {
            0u8
        };

        let (self_adopted_flag, object_record_stamp) = if entry.self_adopted {
            let object_dir = self.paths.object_dir(&entry.source_sri).ok()?;
            if super::integrity::is_real_directory(&object_dir) {
                return None;
            }
            let rec_path = super::object_record::object_record_path(&object_dir).ok()?;
            if !super::integrity::parent_is_real_dir(&rec_path) {
                return None;
            }
            let rec_stamp = super::warm_index::FileStamp::from_file_path(&rec_path)?;
            if rec_stamp != entry.object_record_stamp {
                return None;
            }
            (super::warm_index::FLAG_SELF_ADOPTED, rec_stamp)
        } else {
            (0u8, super::warm_index::FileStamp::ZERO)
        };

        // Capture timestamp STRICTLY AFTER all `stat()`/`fstatat()` calls above
        // (on Linux 6.13+ `FS_MGTIME`, those stats set `I_CTIME_QUERIED`, so any
        // subsequent mutation is guaranteed to advance `ctime >= captured`).
        let (captured_at_secs, captured_at_nanos) = super::warm_index::now_unix_parts();
        let captured_total =
            i128::from(captured_at_secs) * 1_000_000_000 + i128::from(captured_at_nanos);

        let mut max_change = pkg_json_stamp
            .latest_change_nanos()
            .max(pkg_dir_stamp.latest_change_nanos())
            .max(dep_dirs_max_change);
        let mut max_ctime = pkg_json_stamp
            .ctime_nanos_i128()
            .max(pkg_dir_stamp.ctime_nanos_i128())
            .max(dep_dirs_max_ctime);
        if self_adopted_flag != 0 {
            max_change = max_change.max(object_record_stamp.latest_change_nanos());
            max_ctime = max_ctime.max(object_record_stamp.ctime_nanos_i128());
        }

        let fine_ctime_flag = if super::warm_index::is_capture_non_racy(captured_total, max_change)
        {
            0u8
        } else if fine_ctime_trusted && max_ctime > 0 && max_ctime < captured_total {
            super::warm_index::FLAG_FINE_CTIME_CAPTURED
        } else {
            return None;
        };

        let record = super::warm_index::WarmLinkRecord {
            source_sri_hash: super::warm_index::hash_source_sri(&entry.source_sri),
            deps_hash: super::warm_index::hash_deps(&entry.deps),
            dep_dirs_fingerprint,
            pkg_json_stamp,
            pkg_dir_stamp,
            sidecar_stamp,
            snapshot_stamp,
            object_record_stamp,
            captured_at_secs,
            captured_at_nanos,
            flags: self_adopted_flag | embedded_flag | fine_ctime_flag,
        };
        Some((super::warm_index::key_digest(key), record))
    }

    pub fn invalidate_warm_link_entry(&self, key: &GraphKey) {
        let link_dir = self.paths.link_dir(key);
        let pkg_dir = link_entry_package_dir(&link_dir, key);
        self.warm_index
            .adopted_prechecks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link_dir);
        self.warm_index
            .scriptless_pkg_dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&pkg_dir);
        self.warm_index
            .pending_cold_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key.digest());
        if let Some(in_flight) = self
            .warm_index
            .cold_flush_invalidated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            in_flight.insert(*key.digest());
        }
        if let Some(lock) = self.warm_index.index.get() {
            lock.write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key.digest());
        } else {
            self.warm_index
                .pending_tombstones
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(*key.digest());
        }
    }

    pub fn flush_warm_link_index(&self) {
        // Serialize concurrent in-process flushers (e.g. workspace members
        // sharing one `Store`) so `finish_flush_snapshot` always applies in the
        // exact same order as the on-disk flock merge, while keeping the
        // `warm_index.index` RwLock unlocked during disk I/O.
        let _flush_guard = self
            .warm_index
            .flush_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        struct ClearColdFlushGuard<'a>(
            &'a std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>>,
        );
        impl Drop for ClearColdFlushGuard<'_> {
            fn drop(&mut self) {
                *self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
        }
        *self
            .warm_index
            .cold_flush_invalidated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(std::collections::HashSet::new());
        let _clear_cold_flush = ClearColdFlushGuard(&self.warm_index.cold_flush_invalidated);
        let pending_cold = if self.bypass_warm_index && !clone_guards_distrusted() {
            std::collections::HashMap::new()
        } else {
            std::mem::take(
                &mut *self
                    .warm_index
                    .pending_cold_entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        };
        if !pending_cold.is_empty()
            && self.warm_link_index_enabled()
            && !self.bypass_warm_index
            && !clone_guards_distrusted()
        {
            let fine_ctime_trusted = self.clone_trust().guard;
            let entries: Vec<PendingColdWarmEntry> = pending_cold.into_values().collect();
            let captured: Vec<([u8; 32], super::warm_index::WarmLinkRecord)> = if entries.len()
                >= 64
            {
                let workers = lpm_common::resources::effective_cpu_count().clamp(1, 4);
                if workers > 1 {
                    let chunk_size = entries.len().div_ceil(workers);
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(workers);
                        for chunk in entries.chunks(chunk_size) {
                            handles.push(scope.spawn(move || {
                                let mut out = Vec::with_capacity(chunk.len());
                                for entry in chunk {
                                    if let Some(rec) = self
                                        .capture_cold_warm_link_record(entry, fine_ctime_trusted)
                                    {
                                        out.push(rec);
                                    }
                                }
                                out
                            }));
                        }
                        let mut merged = Vec::with_capacity(entries.len());
                        for handle in handles {
                            if let Ok(part) = handle.join() {
                                merged.extend(part);
                            }
                        }
                        merged
                    })
                } else {
                    entries
                        .iter()
                        .filter_map(|e| self.capture_cold_warm_link_record(e, fine_ctime_trusted))
                        .collect()
                }
            } else {
                entries
                    .iter()
                    .filter_map(|e| self.capture_cold_warm_link_record(e, fine_ctime_trusted))
                    .collect()
            };
            if !captured.is_empty() {
                let mut guard = self
                    .warm_index_lock()
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let invalidated = self
                    .warm_index
                    .cold_flush_invalidated
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .unwrap_or_default();
                let pending_now = std::mem::take(
                    &mut *self
                        .warm_index
                        .pending_tombstones
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                if !pending_now.is_empty() {
                    guard.apply_pending_removals(&pending_now);
                }
                if !clone_guards_distrusted() {
                    for (digest, record) in captured {
                        if !invalidated.contains(&digest) && !guard.has_pending_removal(&digest) {
                            guard.insert(digest, record);
                        }
                    }
                }
            }
        }
        drop(_clear_cold_flush);
        let pending = std::mem::take(
            &mut *self
                .warm_index
                .pending_tombstones
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if let Some(lock) = self.warm_index.index.get() {
            // Snapshot pending deltas under a brief write lock and perform the
            // cross-process file lock + disk read-merge-write outside the RwLock
            // so concurrent workspace members sharing this Store never stall.
            let snapshot = {
                let mut guard = lock
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !pending.is_empty() {
                    guard.apply_pending_removals(&pending);
                }
                guard.take_flush_snapshot()
            };
            if let Some(snapshot) = snapshot {
                match snapshot.flush_to_disk() {
                    Ok(merged) => {
                        lock.write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .finish_flush_snapshot(merged);
                    }
                    Err(failed) => {
                        lock.write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .restore_failed_flush_snapshot(*failed);
                    }
                }
            }
        } else if !pending.is_empty()
            && cfg!(any(unix, windows))
            && !super::warm_index::warm_index_disabled_by_env()
        {
            super::warm_index::WarmLinkIndex::flush_removals_if_exists(self.paths.root(), &pending);
        }
    }

    /// Snapshot of materialized package directories verified in this `Store`
    /// run to have no install-phase scripts and no `binding.gyp`.
    pub fn verified_scriptless_pkg_dirs(&self) -> std::collections::HashSet<PathBuf> {
        self.warm_index
            .scriptless_pkg_dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Cheap lock-read check for whether `pkg_dir` was already verified
    /// scriptless in this `Store`, avoiding cloning the full `HashSet<PathBuf>`
    /// across workspace members.
    pub fn is_verified_scriptless_pkg_dir(&self, pkg_dir: &Path) -> bool {
        self.warm_index
            .scriptless_pkg_dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(pkg_dir)
    }

    /// Record a freshly materialized, unpatched CAS package directory whose
    /// `ObjectRecord` was verified to have zero install-phase scripts and no
    /// root `binding.gyp`.
    pub fn mark_verified_scriptless_pkg_dir(&self, pkg_dir: PathBuf) {
        self.warm_index
            .scriptless_pkg_dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(pkg_dir);
    }

    pub fn mark_verified_scriptless_pkg_dirs(&self, pkg_dirs: impl IntoIterator<Item = PathBuf>) {
        let mut iter = pkg_dirs.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        self.warm_index
            .scriptless_pkg_dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(iter);
    }

    /// Fast `lstat`-only check for whether the warm-link index file exists on
    /// disk without synchronously loading and decoding the index on an async
    /// worker thread.
    pub fn warm_link_index_file_exists(&self) -> bool {
        if !self.warm_index_allowed() || super::warm_index::warm_index_disabled_by_env() {
            return false;
        }
        if let Some(lock) = self.warm_index.index.get() {
            return !lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty();
        }
        let path = self
            .paths
            .root()
            .join(super::warm_index::WARM_INDEX_FILENAME);
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
    }

    fn adopted_precheck_for(&self, link_dir: &Path, source_sri: &str) -> Option<AdoptedPrecheck> {
        self.warm_index
            .adopted_prechecks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(link_dir)
            .filter(|entry| entry.source_sri == source_sri)
            .cloned()
    }

    /// Lets tests exercise copying link entries early on whatever volume the
    /// test's temporary directory is on.
    #[cfg(all(test, unix))]
    fn with_link_preclones_on_any_volume(mut self) -> Self {
        self.copies_link_entries_early_on_any_volume = true;
        self
    }

    /// Lets tests run this store as an install whose project runs install
    /// scripts of its own does, without the process-wide switch.
    #[cfg(all(test, unix))]
    fn distrusting_clone_guards(mut self) -> Self {
        self.distrusts_clone_guards = true;
        self
    }

    /// Lets tests treat the store's volume as one whose clone change times
    /// can or can't be trusted, whatever volume holds the temporary directory.
    #[cfg(all(test, target_os = "macos"))]
    fn with_clone_change_times_trusted(mut self, trusted: bool) -> Self {
        self.volume_is_apfs = Arc::new(std::sync::OnceLock::from(trusted));
        self
    }

    #[cfg(test)]
    fn with_stream_staging_hooks(mut self, hooks: StreamStagingHooks) -> Self {
        self.stream_staging_hooks = hooks;
        self
    }

    #[cfg(test)]
    fn with_object_publish_barriers(
        mut self,
        arrived: Arc<std::sync::Barrier>,
        resume: Arc<std::sync::Barrier>,
    ) -> Self {
        self.object_publish_barriers = Some((arrived, resume));
        self
    }

    /// The path helper this Store wraps.
    pub fn paths(&self) -> &StoreV2Paths {
        &self.paths
    }

    /// Resolve `objects/<sri>/` or, on non-reflink Linux volumes where a
    /// scriptless object was moved directly into its first link entry, that
    /// adopted link package directory.
    pub fn resolved_object_dir(&self, sri: &str) -> Result<PathBuf, LpmError> {
        self.paths.resolved_object_dir(sri)
    }

    /// Run `f` with the resolved on-disk package directory for `sri` while
    /// holding the in-process object-move read lock.
    pub fn with_resolved_object_dir<T>(
        &self,
        sri: &str,
        f: impl FnOnce(&Path) -> T,
    ) -> Result<T, LpmError> {
        self.paths.with_resolved_object_dir(sri, f)
    }

    /// Cheap existence check covering both `objects/<sri>/` and adopted link
    /// package directories.
    pub fn has_object_or_adopted(&self, sri: &str) -> bool {
        self.paths.has_object_or_adopted(sri)
    }

    /// Cheap existence and identity check covering both `objects/<sri>/` and
    /// adopted link package directories. Returns `true` only when the stored
    /// object exists AND is bound to `(name, version)` via `verified_for` (or
    /// `manifest_name`+`manifest_version` for legacy records without `verified_for`).
    ///
    /// Uses a lock-free read-only probe on the hot path and avoids taking the
    /// global object-move lock unless a legacy record requires identity backfill.
    pub fn has_object_or_adopted_for_package(&self, sri: &str, name: &str, version: &str) -> bool {
        let Ok(canonical) = self.paths.object_dir(sri) else {
            return false;
        };
        let canonical_exists = super::integrity::is_real_directory(&canonical);
        if self.file_cas.is_none()
            && let Some(record) = read_object_record(&canonical)
            && record.source_sri == sri
        {
            if canonical_exists && record.adopted_link_pkg_dir.is_none() {
                if record.matches_requested_identity(name, version) {
                    return true;
                }
                if !record.verified_for.is_empty() {
                    return false;
                }
            }
            let target_dir = if canonical_exists {
                Some(canonical.clone())
            } else {
                let _move_read_guard = self
                    .object_move_lock(sri)
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                resolve_adopted_link_pkg_dir(self.paths.root(), &record)
            };
            let Some(target_dir) = target_dir else {
                return false;
            };
            if record.matches_requested_identity(name, version) {
                return true;
            }
            if record.verified_for.is_empty()
                && (record.manifest_name.is_none() || record.manifest_version.is_none())
            {
                let (disk_name, disk_version) = read_manifest_identity_from_dir(&target_dir);
                let matched = super::object_record::identity_matches_requested(
                    record.manifest_name.as_deref().or(disk_name.as_deref()),
                    record
                        .manifest_version
                        .as_deref()
                        .or(disk_version.as_deref()),
                    &record.verified_for,
                    name,
                    version,
                );
                if canonical_exists
                    && record.adopted_link_pkg_dir.is_none()
                    && (disk_name.is_some() || disk_version.is_some())
                {
                    self.try_backfill_manifest_identity_locked(
                        sri,
                        &canonical,
                        &record,
                        disk_name.as_deref(),
                        disk_version.as_deref(),
                    );
                }
                return matched;
            }
            return false;
        }
        if canonical_exists {
            let sidecar_verified_for =
                super::object_record::read_verified_for_sidecar(&canonical, sri);
            if !sidecar_verified_for.is_empty() {
                return super::object_record::identity_matches_requested(
                    None,
                    None,
                    &sidecar_verified_for,
                    name,
                    version,
                );
            }
            let (disk_name, disk_version) = read_manifest_identity_from_dir(&canonical);
            return disk_name.as_deref() == Some(name) && disk_version.as_deref() == Some(version);
        }
        false
    }

    fn object_move_lock(&self, sri: &str) -> &'static std::sync::RwLock<()> {
        global_object_move_lock(self.paths.root(), sri)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_adopted_object_reusable(
        &self,
        object_dir: &Path,
        adopted: &Path,
        link_dir: &Path,
        adopted_key_digest: &str,
        embedded_snapshot: Option<super::integrity::TreeSnapshot>,
        record: &mut ObjectRecord,
        policy: ObjectIntegrityPolicy,
    ) -> bool {
        // O(1) fast path on warm hits: if the adopting link's tree snapshot
        // shares the same recorded `metadata_integrity` and its shallow guard
        // matches (non-racy >2s on any filesystem when clone guards are not
        // distrusted, or within a fine-ctime capture window on APFS/6.13+),
        // ctimes and mtimes have not shifted (e.g. not an `actions/cache` restore).
        let clone_trust = self.clone_trust();
        let (snapshot_opt, snapshot_embedded) = match embedded_snapshot {
            Some(snap) => (Some(snap), true),
            None => (read_tree_snapshot(link_dir), false),
        };
        if clone_trust.non_racy_guard
            && record.tree_snapshot.metadata_basis == MetadataBasis::Strict
            && let Some(snapshot) = snapshot_opt
            && snapshot.metadata_basis == MetadataBasis::Strict
            && snapshot.metadata_integrity == record.tree_snapshot.metadata_integrity
            && let Some(recorded_guard) = snapshot.shallow_guard()
            && let Some(current_guard) = read_shallow_package_guard(adopted)
            && (current_guard.matches_non_racy(&recorded_guard)
                || (clone_trust.guard
                    && current_guard
                        .matches_clone_capture(&recorded_guard, snapshot.cloned_after_nanos)))
        {
            let snapshot_stamp = if snapshot_embedded {
                Some(super::warm_index::FileStamp::ZERO)
            } else {
                super::warm_index::FileStamp::from_file_path(
                    &link_dir.join(super::integrity::TREE_SNAPSHOT_FILENAME),
                )
            };
            if let Ok(record_path) = super::object_record::object_record_path(object_dir)
                && let Some(record_stamp) =
                    super::warm_index::FileStamp::from_file_path(&record_path)
                && let Some(snapshot_stamp) = snapshot_stamp
            {
                self.warm_index
                    .adopted_prechecks
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        link_dir.to_path_buf(),
                        AdoptedPrecheck {
                            source_sri: record.source_sri.clone(),
                            record_path,
                            record_stamp,
                            snapshot_stamp,
                            snapshot_embedded,
                            snapshot,
                        },
                    );
            }
            return true;
        }
        if record.tree_snapshot.metadata_basis == MetadataBasis::StructuralWindow {
            if verify_structural_window_record(adopted, record, policy, true).unwrap_or(false) {
                return true;
            }
            let lock = self.acquire_build_entry_read_lock_or_readonly(adopted_key_digest);
            if !super::integrity::is_real_directory(object_dir) && matches!(lock, Ok(Some(_))) {
                remove_object_record_best_effort(object_dir);
            }
            return false;
        }
        let Ok(actual) = compute_tree_metadata_integrities(adopted) else {
            return false;
        };
        if actual.metadata == record.tree_snapshot.metadata_integrity {
            return true;
        }
        if super::tree_hash::compute_tree_metadata_integrity_ignoring_os_junk(adopted)
            .is_ok_and(|clean| clean == record.tree_snapshot.metadata_integrity)
        {
            strip_root_os_junk_files(adopted);
            return true;
        }
        if trust_restored_store_enabled(policy)
            && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                == Some(actual.metadata_no_ctime.as_str())
        {
            return true;
        }
        let has_tree_content_baseline =
            record.tree_snapshot.content_integrity != source_object_integrity(&record.source_sri);
        if has_tree_content_baseline {
            let schema = record.tree_snapshot.content_schema();
            if let Ok(actual_tree) = compute_object_tree_integrities_for_schema(adopted, schema)
                && actual_tree.content == record.tree_snapshot.content_integrity
            {
                record
                    .tree_snapshot
                    .reset_to_strict_metadata(actual_tree.metadata, actual_tree.metadata_no_ctime);
                let _ = replace_object_record(object_dir, record);
                return true;
            }
        }
        // Unverifiable ctime shift (e.g. `actions/cache` restore under lazy
        // `EntryDigestV2` without `LPM_TRUST_RESTORED_STORE=1`) or tampered
        // adopted tree: drop the stale object record once synchronized so the
        // fetch phase cleanly re-downloads instead of failing during linking.
        let lock = self.acquire_build_entry_read_lock_or_readonly(adopted_key_digest);
        if !super::integrity::is_real_directory(object_dir) && matches!(lock, Ok(Some(_))) {
            remove_object_record_best_effort(object_dir);
        }
        false
    }

    fn resolve_adopted_object_dir(
        &self,
        object_dir: &Path,
        sri: &str,
        policy: ObjectIntegrityPolicy,
    ) -> Option<(PathBuf, ObjectRecord)> {
        if self.file_cas.is_some() || policy != ObjectIntegrityPolicy::Source {
            return None;
        }
        let mut record = read_object_record(object_dir)?;
        if record.adopted_link_pkg_dir.is_none()
            || record.source_sri != sri
            || record.object_integrity != source_object_integrity(sri)
        {
            return None;
        }
        if let Some((adopted, link_dir, adopted_key_digest, embedded_snapshot)) =
            super::object_record::resolve_adopted_link_details(self.paths.root(), &record)
        {
            return self
                .verify_adopted_object_reusable(
                    object_dir,
                    &adopted,
                    &link_dir,
                    &adopted_key_digest,
                    embedded_snapshot,
                    &mut record,
                    policy,
                )
                .then_some((adopted, record));
        }
        // Cross-process mid-adoption window: another process may have moved
        // `objects/<sri>` into `links/<key1>.tmp.*` and still hold the per-SRI
        // adopt lock and `build-entry-locks/<digest>` while staging symlinks
        // and sidecars. Wait on both before concluding the adopted entry is gone!
        let _adopt_wait_lock = self.wait_for_existing_object_adopt_lock(sri).ok().flatten();
        if let Some(adopted_digest) = record.adopted_link_graph_key_digest.as_deref() {
            let lock = self.acquire_build_entry_read_lock_or_readonly(adopted_digest);
            // Re-read the record after synchronizing in case another adopter won
            // or rolled back while we waited.
            if let Some(fresh_record) = read_object_record(object_dir)
                && fresh_record.source_sri == sri
                && fresh_record.object_integrity == source_object_integrity(sri)
            {
                record = fresh_record;
            }
            if let Some((adopted, link_dir, adopted_key_digest, embedded_snapshot)) =
                super::object_record::resolve_adopted_link_details(self.paths.root(), &record)
            {
                return self
                    .verify_adopted_object_reusable(
                        object_dir,
                        &adopted,
                        &link_dir,
                        &adopted_key_digest,
                        embedded_snapshot,
                        &mut record,
                        policy,
                    )
                    .then_some((adopted, record));
            }
            if super::integrity::is_real_directory(object_dir) {
                // Adopting process rolled back and restored `objects/<sri>`.
                return None;
            }
            // Only remove a stale pointer once synchronized against the
            // adopting entry's build lock and both paths are confirmed absent.
            if matches!(lock, Ok(Some(_))) {
                remove_object_record_best_effort(object_dir);
            }
            return None;
        }
        // Legacy adopted record without `adopted_link_graph_key_digest`: do
        // not blindly delete a potentially live record under a shared lock.
        None
    }

    /// Whether this store may move freshly extracted scriptless objects
    /// directly into their first `links/<graph-key>` entry via `rename()` on
    /// supported local filesystems (Linux `ext4`/`xfs`/`btrfs`/`zfs`/`bcachefs`/
    /// `f2fs`/`overlayfs`/`tmpfs`, macOS `APFS`, and Windows `NTFS`/`ReFS`)
    /// when `objects/` and `links/` share a rename domain.
    pub fn uses_direct_link_rename(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            use super::fs_util::linux_copy::{
                BCACHEFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, F2FS_SUPER_MAGIC,
                OVERLAYFS_SUPER_MAGIC, TMPFS_MAGIC, XFS_SB_MAGIC, ZFS_SUPER_MAGIC,
                statfs_type_cached,
            };

            #[cfg(test)]
            if self.distrusts_clone_guards {
                return false;
            }
            if !self.allow_direct_link_rename
                || self.file_cas.is_some()
                || self.object_integrity_policy != ObjectIntegrityPolicy::Source
                || self.security_analysis_policy.is_enabled()
                || clone_guards_distrusted()
                || std::env::var_os("LPM_DISABLE_EXT4_DIRECT_RENAME").is_some()
                || self
                    .linux_direct_link_rename_exdev
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                return false;
            }
            let fs_ok = *self.linux_direct_link_rename.get_or_init(|| {
                matches!(
                    statfs_type_cached(self.paths.root()),
                    Some(
                        EXT4_SUPER_MAGIC
                            | OVERLAYFS_SUPER_MAGIC
                            | TMPFS_MAGIC
                            | XFS_SB_MAGIC
                            | BTRFS_SUPER_MAGIC
                            | ZFS_SUPER_MAGIC
                            | BCACHEFS_SUPER_MAGIC
                            | F2FS_SUPER_MAGIC
                    )
                )
            });
            if !fs_ok {
                return false;
            }
            // Reject distinct subvolumes/datasets (e.g. separate Btrfs
            // subvolumes or ZFS datasets for `objects/` and `links/`).
            self.objects_and_links_same_unix_device()
        }
        #[cfg(target_os = "macos")]
        {
            #[cfg(test)]
            if self.distrusts_clone_guards {
                return false;
            }
            if !self.allow_direct_link_rename
                || self.file_cas.is_some()
                || self.object_integrity_policy != ObjectIntegrityPolicy::Source
                || self.security_analysis_policy.is_enabled()
                || clone_guards_distrusted()
                || std::env::var_os("LPM_DISABLE_MACOS_DIRECT_RENAME").is_some()
                || std::env::var_os("LPM_DISABLE_EXT4_DIRECT_RENAME").is_some()
            {
                return false;
            }
            let fs_ok = *self
                .store_root_is_apfs
                .get_or_init(|| macos_volume_is_apfs(self.paths.root()));
            if !fs_ok {
                return false;
            }
            self.objects_and_links_same_unix_device()
        }
        #[cfg(windows)]
        {
            #[cfg(test)]
            if self.distrusts_clone_guards {
                return false;
            }
            if !self.allow_direct_link_rename
                || self.file_cas.is_some()
                || self.object_integrity_policy != ObjectIntegrityPolicy::Source
                || self.security_analysis_policy.is_enabled()
                || clone_guards_distrusted()
                || std::env::var_os("LPM_DISABLE_WINDOWS_DIRECT_RENAME").is_some()
                || std::env::var_os("LPM_DISABLE_EXT4_DIRECT_RENAME").is_some()
            {
                return false;
            }
            let fs_ok = *self
                .windows_direct_link_rename
                .get_or_init(|| windows_path_is_local_ntfs_or_refs(self.paths.root()));
            if !fs_ok {
                return false;
            }
            same_windows_volume_if_both_present(
                &self.paths.objects_root(),
                &self.paths.links_root(),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            false
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn objects_and_links_same_unix_device(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        if let Some(&same) = self.objects_links_same_device.get() {
            return same;
        }
        match (
            std::fs::symlink_metadata(self.paths.objects_root()),
            std::fs::symlink_metadata(self.paths.links_root()),
        ) {
            (Ok(ma), Ok(mb)) => {
                let same = ma.dev() == mb.dev();
                let _ = self.objects_links_same_device.set(same);
                same
            }
            _ => true,
        }
    }

    /// Returns the `links/<graph-key>` directory currently holding the adopted
    /// object for `segment` (if `objects/<segment>` was adopted into `links/`).
    pub fn adopted_link_dir_for_segment(&self, segment: &str) -> Option<PathBuf> {
        if segment.is_empty()
            || segment.contains('/')
            || segment.contains('\\')
            || segment == "."
            || segment == ".."
        {
            return None;
        }
        let canonical = self.paths.objects_root().join(segment);
        let record = super::object_record::read_object_record(&canonical)?;
        super::object_record::resolve_adopted_link_details(self.paths.root(), &record)
            .map(|(_, link_dir, _, _)| link_dir)
    }

    /// Promotes an adopted `links/<key>/node_modules/<pkg>` back to
    /// `objects/<segment>` before `lpm cache prune --apply` deletes an orphaned
    /// `links/<key>` that is still referenced by another surviving link entry.
    /// Must be called under the store's exclusive lock.
    pub fn promote_adopted_object_segment_for_prune(
        &self,
        segment: &str,
    ) -> Result<bool, LpmError> {
        if segment.is_empty()
            || segment.contains('/')
            || segment.contains('\\')
            || segment == "."
            || segment == ".."
        {
            return Ok(false);
        }
        let canonical = self.paths.objects_root().join(segment);
        if super::integrity::is_real_directory(&canonical) {
            return Ok(false);
        }
        let Some(mut record) = super::object_record::read_object_record(&canonical) else {
            return Ok(false);
        };
        let Some((pkg_dir, _, _, _)) =
            super::object_record::resolve_adopted_link_details(self.paths.root(), &record)
        else {
            return Ok(false);
        };
        // Verify the adopted link directory has not been tampered with before
        // promoting it back into `objects/<segment>`.
        let verified_by_blake3 =
            if let Some(expected_blake3) = record.tree_content_digest.as_deref() {
                let matches = super::tree_hash::compute_object_tree_blake3_content_digest(
                    &pkg_dir,
                    false,
                    record.readonly_files,
                )
                .is_ok_and(|(digest, _, _)| digest == expected_blake3)
                    || super::tree_hash::compute_object_tree_blake3_content_digest(
                        &pkg_dir,
                        true,
                        record.readonly_files,
                    )
                    .is_ok_and(|(digest, _, _)| {
                        if digest == expected_blake3 {
                            strip_root_os_junk_files(&pkg_dir);
                            true
                        } else {
                            false
                        }
                    });
                if !matches {
                    return Err(LpmError::Store(format!(
                        "cache prune: refusing to promote tampered adopted object at {}",
                        pkg_dir.display()
                    )));
                }
                if let Ok(actual_metadata) = compute_tree_metadata_integrities(&pkg_dir) {
                    record.tree_snapshot.reset_to_strict_metadata(
                        actual_metadata.metadata,
                        actual_metadata.metadata_no_ctime,
                    );
                }
                true
            } else {
                false
            };
        if !verified_by_blake3
            && record.tree_snapshot.metadata_basis == MetadataBasis::StructuralWindow
        {
            if !verify_structural_window_record(
                &pkg_dir,
                &record,
                self.object_integrity_policy,
                true,
            )? {
                return Err(LpmError::Store(format!(
                    "cache prune: refusing to promote unverifiable adopted object at {}",
                    pkg_dir.display()
                )));
            }
        } else if !verified_by_blake3 {
            let actual_metadata = compute_tree_metadata_integrities(&pkg_dir)?;
            if actual_metadata.metadata != record.tree_snapshot.metadata_integrity {
                let os_junk_only =
                    super::tree_hash::compute_tree_metadata_integrity_ignoring_os_junk(&pkg_dir)
                        .is_ok_and(|clean| clean == record.tree_snapshot.metadata_integrity);
                if os_junk_only {
                    strip_root_os_junk_files(&pkg_dir);
                } else {
                    let restored_trusted =
                        trust_restored_store_enabled(self.object_integrity_policy)
                            && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                                == Some(actual_metadata.metadata_no_ctime.as_str());
                    if restored_trusted {
                        record.tree_snapshot.reset_to_strict_metadata(
                            actual_metadata.metadata,
                            actual_metadata.metadata_no_ctime,
                        );
                    } else {
                        let has_tree_content_baseline = record.tree_snapshot.content_integrity
                            != source_object_integrity(&record.source_sri);
                        if !has_tree_content_baseline {
                            return Err(LpmError::Store(format!(
                                "cache prune: refusing to promote unverifiable adopted object at {}",
                                pkg_dir.display()
                            )));
                        }
                        let schema = record.tree_snapshot.content_schema();
                        let actual_tree =
                            compute_object_tree_integrities_for_schema(&pkg_dir, schema)?;
                        if actual_tree.content != record.tree_snapshot.content_integrity {
                            return Err(LpmError::Store(format!(
                                "cache prune: refusing to promote tampered adopted object at {}",
                                pkg_dir.display()
                            )));
                        }
                        record.tree_snapshot.reset_to_strict_metadata(
                            actual_tree.metadata,
                            actual_tree.metadata_no_ctime,
                        );
                    }
                }
            }
        }
        if let Some(parent) = canonical.parent() {
            ensure_store_tier_dir_locked(parent).map_err(|e| {
                LpmError::Store(format!("failed to ensure virtual-store objects dir: {e}"))
            })?;
        }
        match rename_entry_with_retry(&pkg_dir, &canonical, &[5, 15, 50]) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::CrossesDevices
                    || is_windows_sharing_or_access_denied(&e) =>
            {
                // Subvolume/dataset/projid boundary or live Windows reader
                // holding `pkg_dir`: copy-promote into a temp sibling inside
                // `objects/` and atomically rename into place.
                let promote_tmp = tmp_sibling(&canonical);
                let _ = lpm_common::remove_path_entry(&promote_tmp);
                let promoted_meta = match materialize_into_with_integrity(
                    &pkg_dir,
                    &promote_tmp,
                    false,
                    false,
                    !self.uses_serialized_volume_metadata(),
                ) {
                    Ok(Some(digests)) => digests,
                    Ok(None) => match compute_tree_metadata_integrities(&promote_tmp) {
                        Ok(digests) => digests,
                        Err(err) => {
                            let _ = lpm_common::remove_path_entry(&promote_tmp);
                            return Err(err);
                        }
                    },
                    Err(err) => {
                        let _ = lpm_common::remove_path_entry(&promote_tmp);
                        return Err(err);
                    }
                };
                if let Err(rename_err) =
                    rename_entry_with_retry(&promote_tmp, &canonical, &[5, 15, 50, 150])
                {
                    let _ = lpm_common::remove_path_entry(&promote_tmp);
                    return Err(LpmError::Store(format!(
                        "cache prune: failed to copy-promote adopted object {} back to {}: {rename_err}",
                        pkg_dir.display(),
                        canonical.display()
                    )));
                }
                record.tree_snapshot.reset_to_strict_metadata(
                    promoted_meta.metadata,
                    promoted_meta.metadata_no_ctime,
                );
            }
            Err(e) => {
                return Err(LpmError::Store(format!(
                    "cache prune: failed to promote adopted object {} back to {}: {e}",
                    pkg_dir.display(),
                    canonical.display()
                )));
            }
        }
        record.adopted_link_pkg_dir = None;
        record.adopted_link_graph_key_digest = None;
        replace_object_record(&canonical, &record)?;
        Ok(true)
    }

    /// Opt this store handle into or out of direct `objects/<sri>` -> `links/<key>`
    /// rename adoption on supported local volumes (Linux, macOS APFS, Windows).
    pub fn with_direct_link_rename(mut self, enabled: bool) -> Self {
        self.allow_direct_link_rename = enabled;
        self
    }

    #[cfg(test)]
    pub(crate) fn without_direct_link_rename(self) -> Self {
        self.with_direct_link_rename(false)
    }

    /// Returns `true` if `segment` (a filename under `objects/`, e.g. `sha512-...`)
    /// has a valid sidecar `ObjectRecord` whose `adopted_link_pkg_dir` currently
    /// resolves to a real package directory inside `links/`.
    pub fn is_valid_adopted_object_segment(&self, segment: &str) -> bool {
        if segment.is_empty()
            || segment.contains('/')
            || segment.contains('\\')
            || segment == "."
            || segment == ".."
        {
            return false;
        }
        let canonical = self.paths.objects_root().join(segment);
        super::object_record::read_object_record(&canonical).is_some_and(|record| {
            super::object_record::resolve_adopted_link_pkg_dir(self.paths.root(), &record).is_some()
        })
    }

    /// Enumerates all object segments that were atomically adopted into their
    /// first `links/<key>/node_modules/<pkg>/` directory and whose adopted
    /// directory still exists on disk.
    pub fn adopted_object_segments(&self) -> Result<Vec<String>, LpmError> {
        let objects_root = self.paths.objects_root();
        let metadata_root = objects_root.join(super::integrity::OBJECT_METADATA_DIR);
        let entries = match std::fs::read_dir(&metadata_root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut segments = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with(super::object_record::VERIFIED_FOR_SIDECAR_EXTENSION) {
                continue;
            }
            let Some(segment) = name_str.strip_suffix(".json") else {
                continue;
            };
            if lpm_common::atomic_write::is_atomic_temp_name(name_str) {
                continue;
            }
            let canonical = objects_root.join(segment);
            if canonical.exists() {
                continue;
            }
            if self.is_valid_adopted_object_segment(segment) {
                segments.push(segment.to_owned());
            }
        }
        Ok(segments)
    }

    /// Return a shallow clone of this store handle that seeds `verified_for`
    /// with `(name, version)` during initial object publication, avoiding an
    /// extra lock + read + atomic sidecar rewrite on every cold package.
    pub fn with_verified_coordinate(&self, name: &str, version: &str) -> Self {
        let mut cloned = self.clone();
        if !name.is_empty() && !version.is_empty() {
            cloned.verified_coordinate = Some(Arc::new((name.to_owned(), version.to_owned())));
        }
        cloned
    }

    pub fn object_integrity_policy(&self) -> ObjectIntegrityPolicy {
        self.object_integrity_policy
    }

    /// Whether the active integrity policy permits the shallow package guard
    /// for the given object SRI (always false under `Tree` policy or for local
    /// `file:`/`link:` snapshots).
    pub fn source_policy_allows_shallow_guard_for_sri(&self, source_sri: &str) -> bool {
        if self.object_integrity_policy != ObjectIntegrityPolicy::Source {
            return false;
        }
        self.paths.object_dir(source_sri).is_ok_and(|dir| {
            source_policy_uses_source_integrity(&dir, self.object_integrity_policy)
        })
    }

    /// Return the policy used for extraction and cache-hit backfills.
    pub fn security_analysis_policy(&self) -> SecurityAnalysisPolicy {
        self.security_analysis_policy
    }

    /// Whether this store handle uses v3 file-level CAS rather than v2 object dirs.
    pub fn uses_file_cas(&self) -> bool {
        self.file_cas.is_some()
    }

    fn prepare_file_cas_source(
        &self,
        object_dir: &Path,
        published_object_dir: &Path,
        source_sri: &str,
        local_source: bool,
    ) -> Result<Option<PreparedSourceRecord>, LpmError> {
        self.file_cas
            .as_ref()
            .map(|cas| {
                cas.ingest_object_tree_as(
                    object_dir,
                    published_object_dir,
                    source_sri,
                    local_source,
                )
            })
            .transpose()
    }

    fn finish_file_cas_source(
        &self,
        object_dir: &Path,
        source_sri: &str,
        local_source: bool,
        prepared: Option<&PreparedSourceRecord>,
        policy: ObjectIntegrityPolicy,
    ) -> Result<FileCasSourceFinish, LpmError> {
        self.finish_file_cas_source_with_timings(
            object_dir,
            source_sri,
            local_source,
            policy,
            FileCasFinishContext {
                prepared,
                reuse_timings: None,
                validation_batch: None,
                holds_adopt_write_lock: false,
            },
        )
    }

    fn finish_file_cas_source_with_timings(
        &self,
        object_dir: &Path,
        source_sri: &str,
        local_source: bool,
        policy: ObjectIntegrityPolicy,
        context: FileCasFinishContext<'_>,
    ) -> Result<FileCasSourceFinish, LpmError> {
        let FileCasFinishContext {
            prepared,
            reuse_timings,
            validation_batch,
            holds_adopt_write_lock,
        } = context;
        let Some(cas) = &self.file_cas else {
            return Ok(FileCasSourceFinish::Ready {
                integrity: None,
                verified_coordinate_persisted: false,
            });
        };
        if let Some(prepared) = prepared {
            cas.publish_source_record(object_dir, prepared)?;
            let verified_coordinate_persisted = if let Some(coord) =
                self.verified_coordinate.as_deref()
                && self.is_store_writable_for_sidecar_update(object_dir)
            {
                if holds_adopt_write_lock {
                    super::object_record::append_verified_for_sidecar_if_needed(
                        object_dir, source_sri, &coord.0, &coord.1,
                    )
                } else if let Ok(Some(_adopt_lock)) =
                    self.acquire_object_adopt_lock_with_retry(source_sri)
                {
                    super::object_record::append_verified_for_sidecar_if_needed(
                        object_dir, source_sri, &coord.0, &coord.1,
                    )
                } else {
                    false
                }
            } else {
                false
            };
            return Ok(FileCasSourceFinish::Ready {
                integrity: None,
                verified_coordinate_persisted,
            });
        }
        let mut cas_timings = FileCasReuseTimings::default();
        let reuse_status = cas.source_reuse_status_with_timings_in_batch(
            object_dir,
            source_sri,
            &mut cas_timings,
            validation_batch.and_then(|batch| batch.file_cas.as_ref()),
        )?;
        if let Some(reuse_timings) = reuse_timings {
            reuse_timings.record_file_cas(cas_timings);
        }
        match reuse_status {
            SourceReuseStatus::Reusable => {
                return Ok(FileCasSourceFinish::Ready {
                    integrity: None,
                    verified_coordinate_persisted: false,
                });
            }
            SourceReuseStatus::CorruptBlob => {
                remove_unusable_object_dir(object_dir, "after v3 CAS blob corruption")?;
                return Ok(FileCasSourceFinish::Unusable);
            }
            SourceReuseStatus::MissingOrInvalid => {}
        }
        let snapshot_tree = read_object_tree_snapshot(object_dir)
            .map(|snapshot| current_tree_content_matches_snapshot(object_dir, &snapshot))
            .transpose()?
            .flatten();
        let Some(snapshot_tree) = snapshot_tree else {
            remove_unusable_object_dir(object_dir, "before v3 CAS metadata reconstruction")?;
            return Ok(FileCasSourceFinish::Unusable);
        };
        let prepared = cas.ingest_object_tree(object_dir, source_sri, local_source)?;
        let integrities = write_object_integrity_for_policy_with_tree(
            object_dir,
            source_sri,
            policy,
            snapshot_tree,
        )?;
        cas.publish_source_record(object_dir, &prepared)?;
        Ok(FileCasSourceFinish::Ready {
            integrity: Some(VerifiedObjectIntegrity::new(integrities.content)),
            verified_coordinate_persisted: false,
        })
    }

    fn try_migrate_prior_virtual_object(
        &self,
        source_sri: &str,
        policy: ObjectIntegrityPolicy,
    ) -> Result<bool, LpmError> {
        let Some(prior_paths) = &self.migration_paths else {
            return Ok(false);
        };
        // Never materialize an inactive sibling store tier (for example
        // `store/v3/build-entry-locks/`) when no prior `objects/` directory
        // exists to migrate from.
        if !super::integrity::is_real_directory(&prior_paths.objects_root()) {
            return Ok(false);
        }
        let source_dir = prior_paths.object_dir(source_sri)?;
        // Hold the prior store's shared per-SRI adopt lock across BOTH the
        // canonical check AND the copy so a concurrent prior-store install
        // cannot direct-rename `source_dir` away mid-migration.
        let _prior_adopt_lock =
            acquire_paths_object_adopt_read_lock_or_readonly(prior_paths, source_sri)
                .ok()
                .flatten();
        let mut _prior_entry_lock = None;
        if !super::integrity::is_real_directory(&source_dir) {
            // Support migrating objects that were atomically direct-renamed into
            // their first `links/<graph-key>/node_modules/<pkg>` entry on Linux
            // direct-rename filesystems.
            let Some(mut record) = read_object_record(&source_dir) else {
                return Ok(false);
            };
            _prior_entry_lock = record
                .adopted_link_graph_key_digest
                .as_deref()
                .and_then(|digest| prior_paths.build_entry_lock_path(digest).ok())
                .and_then(|path| {
                    lpm_common::try_acquire_existing_single_file_shared_lock(&path)
                        .ok()
                        .flatten()
                });
            // Re-read after acquiring prior locks in case the adopter finished
            // or rolled back to canonical `objects/<sri>`.
            if !super::integrity::is_real_directory(&source_dir) {
                if let Some(fresh_record) = read_object_record(&source_dir) {
                    record = fresh_record;
                }
                if record.source_sri != source_sri
                    || record.object_integrity != source_object_integrity(source_sri)
                {
                    return Ok(false);
                }
                let Some((adopted_dir, _, _, _)) =
                    super::object_record::resolve_adopted_link_details(prior_paths.root(), &record)
                else {
                    return Ok(false);
                };
                if has_local_source_sentinel(&adopted_dir) {
                    return Ok(false);
                }
                let has_tree_baseline = record.tree_snapshot.content_integrity
                    != source_object_integrity(&record.source_sri);
                if matches!(policy, ObjectIntegrityPolicy::Tree) && !has_tree_baseline {
                    return Ok(false);
                }
                let valid = if record.tree_snapshot.metadata_basis
                    == MetadataBasis::StructuralWindow
                {
                    verify_structural_window_record(&adopted_dir, &record, policy, false)
                        .unwrap_or(false)
                } else {
                    let Ok(actual_meta) = compute_tree_metadata_integrities(&adopted_dir) else {
                        return Ok(false);
                    };
                    if actual_meta.metadata == record.tree_snapshot.metadata_integrity
                        || (trust_restored_store_enabled(policy)
                            && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                                == Some(actual_meta.metadata_no_ctime.as_str()))
                    {
                        true
                    } else if has_tree_baseline {
                        compute_object_tree_integrities_for_schema(
                            &adopted_dir,
                            record.tree_snapshot.content_schema(),
                        )
                        .is_ok_and(|actual| {
                            actual.content == record.tree_snapshot.content_integrity
                        })
                    } else {
                        false
                    }
                };
                if !valid {
                    return Ok(false);
                }
                self.populate_object_from_existing_tree(
                    &adopted_dir,
                    source_sri,
                    "virtual-store generation migration",
                )?;
                return Ok(true);
            }
        }
        if !is_complete_object_dir(&source_dir) || has_local_source_sentinel(&source_dir) {
            return Ok(false);
        }
        let stored_sri = match read_object_source_sri(&source_dir) {
            Ok(Some(stored_sri)) => stored_sri,
            Ok(None) => return Ok(false),
            Err(error) => {
                tracing::debug!(
                    target = %source_dir.display(),
                    "prior virtual-store object is not migration-safe: {error}"
                );
                return Ok(false);
            }
        };
        if stored_sri != source_sri {
            return Ok(false);
        }
        let expected = match read_object_integrity(&source_dir) {
            Ok(expected) => expected,
            Err(error) => {
                tracing::debug!(
                    target = %source_dir.display(),
                    "prior virtual-store object is not migration-safe: {error}"
                );
                return Ok(false);
            }
        };
        let valid = if matches!(policy, ObjectIntegrityPolicy::Source) {
            expected == source_object_integrity(source_sri)
        } else {
            match read_object_tree_snapshot(&source_dir)
                .map(|snapshot| current_tree_content_matches_snapshot(&source_dir, &snapshot))
                .transpose()
            {
                Ok(Some(Some(actual))) => actual.content == expected,
                Ok(Some(None)) => false,
                Ok(None) => compute_object_tree_integrities(&source_dir)
                    .is_ok_and(|actual| actual.content == expected),
                Err(error) => {
                    tracing::debug!(
                        target = %source_dir.display(),
                        "prior virtual-store object is not migration-safe: {error}"
                    );
                    false
                }
            }
        };
        if !valid {
            return Ok(false);
        }
        self.populate_object_from_existing_tree(
            &source_dir,
            source_sri,
            "virtual-store generation migration",
        )?;
        Ok(true)
    }

    /// Ensure the cached compatibility-island root exists with store-tier
    /// permissions.
    pub fn ensure_compat_root_locked(&self) -> Result<(), LpmError> {
        ensure_store_tier_dir_locked(self.paths.compat_root()).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store compat islands dir at {}: {e}",
                self.paths.compat_root().display()
            ))
        })
    }

    /// Serialize mutation of one graph-keyed link entry across installs and
    /// lifecycle rebuilds.
    pub fn acquire_build_entry_lock(
        &self,
        graph_key_digest: &str,
    ) -> Result<lpm_common::SingleFileExclusiveLockHandle, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            ))
        })?;
        let lock_path = self.paths.build_entry_lock_path(graph_key_digest)?;
        match lpm_common::acquire_single_file_exclusive_lock(lock_path.clone()) {
            Ok(handle) => Ok(handle),
            Err(_) if !locks_root.exists() => {
                invalidate_hardened_store_tier(locks_root);
                ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
                    LpmError::Store(format!(
                        "failed to create virtual-store build-entry locks dir: {error}"
                    ))
                })?;
                lpm_common::acquire_single_file_exclusive_lock(lock_path)
            }
            Err(error) => Err(error),
        }
    }

    pub fn acquire_build_entry_read_lock(
        &self,
        graph_key_digest: &str,
    ) -> Result<lpm_common::SingleFileSharedLockHandle, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            ))
        })?;
        let lock_path = self.paths.build_entry_lock_path(graph_key_digest)?;
        match lpm_common::acquire_single_file_shared_lock(lock_path.clone()) {
            Ok(handle) => Ok(handle),
            Err(_) if !locks_root.exists() => {
                invalidate_hardened_store_tier(locks_root);
                ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
                    LpmError::Store(format!(
                        "failed to create virtual-store build-entry locks dir: {error}"
                    ))
                })?;
                lpm_common::acquire_single_file_shared_lock(lock_path)
            }
            Err(error) => Err(error),
        }
    }

    fn acquire_build_entry_read_lock_or_readonly(
        &self,
        graph_key_digest: &str,
    ) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        if let Err(error) = ensure_store_tier_dir_locked_once(locks_root) {
            if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem
                || is_readonly_owned_real_dir(locks_root, &error)
            {
                if let Ok((_, ExistingBuildEntryReadLock::Held(handle))) =
                    self.try_acquire_existing_build_entry_read_lock(graph_key_digest)
                {
                    return Ok(Some(handle));
                }
                return Ok(None);
            }
            return Err(LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            )));
        }
        match self.acquire_build_entry_read_lock(graph_key_digest) {
            Ok(handle) => Ok(Some(handle)),
            Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
                Ok(None)
            }
            Err(error) => {
                // Degrade gracefully only when the lock tier or lock file is
                // on a read-only filesystem / read-only owned directory.
                if let Ok((_, ExistingBuildEntryReadLock::Held(handle))) =
                    self.try_acquire_existing_build_entry_read_lock(graph_key_digest)
                {
                    return Ok(Some(handle));
                }
                #[cfg(unix)]
                if locks_root.is_dir()
                    && std::fs::metadata(locks_root).is_ok_and(|m| m.permissions().readonly())
                {
                    return Ok(None);
                }
                Err(error)
            }
        }
    }

    fn try_acquire_existing_build_entry_read_lock(
        &self,
        graph_key_digest: &str,
    ) -> Result<(PathBuf, ExistingBuildEntryReadLock), LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        let lock_path = self.paths.build_entry_lock_path(graph_key_digest)?;
        // Validate an existing lock tier without creating it (so restored
        // read-only stores stay read-only while hostile symlinks/widened perms
        // on an existing lock tier are still rejected/hardened). If chmod fails
        // on a read-only filesystem (or owned chmod-denied directory) for an
        // existing real directory, continue into the non-creating read-only
        // shared lock instead of bypassing lock acquisition or failing reuse.
        let locks_dir_present = match harden_store_tier_once_if_present(locks_root) {
            Ok(present) => present,
            Err(error) => {
                let can_degrade_readonly = is_readonly_owned_real_dir(locks_root, &error);
                if !can_degrade_readonly {
                    return Err(LpmError::Store(format!(
                        "failed to validate virtual-store build-entry locks dir: {error}"
                    )));
                }
                true
            }
        };
        if !locks_dir_present {
            return Ok((lock_path, ExistingBuildEntryReadLock::Absent));
        }
        let outcome = match lpm_common::try_acquire_existing_single_file_shared_lock(&lock_path) {
            Ok(Some(handle)) => ExistingBuildEntryReadLock::Held(handle),
            Ok(None) => ExistingBuildEntryReadLock::Absent,
            Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
                ExistingBuildEntryReadLock::ReadOnlyFilesystem
            }
            Err(error) => return Err(error),
        };
        Ok((lock_path, outcome))
    }

    /// Non-blocking cross-process exclusive lock for adopting `objects/<sri>`
    /// into its first link entry. Non-blocking acquisition preserves a strict
    /// deadlock-free lock order (`build_entry_lock(own) -> object_move_lock ->
    /// object_adopt_lock(try)`) across concurrent `lpm` processes.
    fn try_acquire_object_adopt_lock(
        &self,
        sri: &str,
    ) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            ))
        })?;
        let lock_path = self.paths.object_adopt_lock_path(sri)?;
        let file = match lpm_common::open_lock_file_nofollow(&lock_path) {
            Ok(file) => file,
            Err(_) if !locks_root.exists() => {
                invalidate_hardened_store_tier(locks_root);
                ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
                    LpmError::Store(format!(
                        "failed to create virtual-store build-entry locks dir: {error}"
                    ))
                })?;
                lpm_common::open_lock_file_nofollow(&lock_path)?
            }
            Err(error) => return Err(error.into()),
        };
        lpm_common::try_acquire_single_file_exclusive_lock_from_file(file)
    }

    /// Blocking exclusive cross-process lock on `adopt-<sri>.lock` used by
    /// `force_reverify` object replacement and `backfill_security_cache_if_enabled`.
    /// Because every caller acquires `object_move_lock(sri)` before `adopt-<sri>.lock`
    /// and neither holds a `build_entry_lock`, this preserves the strict lock order
    /// while excluding cross-process readers during object replacement, security cache
    /// backfill, and record settlement.
    fn acquire_object_adopt_write_lock(
        &self,
        sri: &str,
    ) -> Result<lpm_common::SingleFileExclusiveLockHandle, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            ))
        })?;
        let lock_path = self.paths.object_adopt_lock_path(sri)?;
        match lpm_common::acquire_single_file_exclusive_lock(lock_path.clone()) {
            Ok(handle) => Ok(handle),
            Err(_) if !locks_root.exists() => {
                invalidate_hardened_store_tier(locks_root);
                ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
                    LpmError::Store(format!(
                        "failed to create virtual-store build-entry locks dir: {error}"
                    ))
                })?;
                lpm_common::acquire_single_file_exclusive_lock(lock_path)
            }
            Err(error) => Err(error),
        }
    }

    fn acquire_object_adopt_read_lock_or_readonly(
        &self,
        sri: &str,
    ) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
        acquire_paths_object_adopt_read_lock_or_readonly(&self.paths, sri)
    }

    /// If another process created `adopt-<sri>.lock` while adopting
    /// `objects/<sri>`, wait on a shared lock until that adoption completes or
    /// rolls back. Never creates a lock file when none exists.
    fn wait_for_existing_object_adopt_lock(
        &self,
        sri: &str,
    ) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
        let locks_root = self.paths.build_entry_locks_root();
        let lock_path = self.paths.object_adopt_lock_path(sri)?;
        let locks_dir_present = match harden_store_tier_once_if_present(locks_root) {
            Ok(present) => present,
            Err(error) if is_readonly_owned_real_dir(locks_root, &error) => true,
            Err(_) => return Ok(None),
        };
        if !locks_dir_present {
            return Ok(None);
        }
        match lpm_common::try_acquire_existing_single_file_shared_lock(&lock_path) {
            Ok(handle) => Ok(handle),
            Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Return the object directory when `sri` is already present and
    /// its object identity is reusable. Incomplete or stale
    /// objects are removed so callers can safely refetch before
    /// linking.
    pub fn reusable_object_dir(&self, sri: &str) -> Result<Option<PathBuf>, LpmError> {
        Ok(self.reusable_object(sri)?.map(|object| object.path))
    }

    /// Return the object directory plus the verified object digest.
    pub fn reusable_object(&self, sri: &str) -> Result<Option<ReusableObject>, LpmError> {
        self.reusable_object_with_policy(sri, self.object_integrity_policy)
    }

    /// Promote a verified adopted `links/<key>/node_modules/<pkg>` back into
    /// `objects/<sri>` so opt-in `install-time-source-analysis = true` can
    /// backfill `.lpm-security.json` in `objects/<sri>` without re-downloading
    /// the tarball and without mutating live directories inside `links/`.
    fn promote_adopted_object_for_security_backfill(
        &self,
        object_dir: &Path,
        adopted_dir: &Path,
        sri: &str,
        record: &ObjectRecord,
    ) -> bool {
        let _move_write_guard = self
            .object_move_lock(sri)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if super::integrity::is_real_directory(object_dir) {
            return true;
        }
        let Some(parent) = object_dir.parent() else {
            return false;
        };
        if ensure_store_tier_dir_locked_once(parent).is_err() {
            return false;
        }
        let promote_tmp = tmp_sibling(object_dir);
        let _ = lpm_common::remove_path_entry(&promote_tmp);
        let promoted_meta = match materialize_into_with_integrity(
            adopted_dir,
            &promote_tmp,
            false,
            false,
            !self.uses_serialized_volume_metadata(),
        ) {
            Ok(Some(digests)) => digests,
            Ok(None) => match compute_tree_metadata_integrities(&promote_tmp) {
                Ok(digests) => digests,
                Err(_) => {
                    let _ = lpm_common::remove_path_entry(&promote_tmp);
                    return false;
                }
            },
            Err(_) => {
                let _ = lpm_common::remove_path_entry(&promote_tmp);
                return false;
            }
        };
        match rename_entry_with_retry(&promote_tmp, object_dir, &[5, 15, 50, 150]) {
            Ok(()) => {
                self.warm_index
                    .adopted_prechecks
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retain(|_, precheck| precheck.source_sri != sri);
                let mut restored = record.clone();
                restored.adopted_link_pkg_dir = None;
                restored.adopted_link_graph_key_digest = None;
                restored.clean_package_root = false;
                restored.tree_snapshot.reset_to_strict_metadata(
                    promoted_meta.metadata,
                    promoted_meta.metadata_no_ctime,
                );
                let _ = replace_object_record(object_dir, &restored);
                true
            }
            Err(_) => {
                let _ = lpm_common::remove_path_entry(&promote_tmp);
                object_dir.exists()
            }
        }
    }

    fn reusable_object_with_policy(
        &self,
        sri: &str,
        policy: ObjectIntegrityPolicy,
    ) -> Result<Option<ReusableObject>, LpmError> {
        let object_dir = match self.paths.object_dir(sri) {
            Ok(dir) => dir,
            Err(_) => {
                // Multi-hash W3C SRI strings (or tokens with `?options`) are valid
                // pins resolved through `checked_pins`, never direct `objects/<sri>`
                // directory keys; malformed SRIs still fail closed here.
                lpm_common::Sri::parse(sri)?;
                return Ok(None);
            }
        };
        let move_read_guard = self
            .object_move_lock(sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let object_missing = std::fs::symlink_metadata(&object_dir)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        if object_missing && !self.try_migrate_prior_virtual_object(sri, policy)? {
            if let Some((adopted_dir, record)) =
                self.resolve_adopted_object_dir(&object_dir, sri, policy)
            {
                if self.security_analysis_policy.is_enabled() {
                    drop(move_read_guard);
                    if self.promote_adopted_object_for_security_backfill(
                        &object_dir,
                        &adopted_dir,
                        sri,
                        &record,
                    ) {
                        self.backfill_security_cache_if_enabled(&object_dir, sri);
                        let (disk_name, disk_version) = if record.manifest_name.is_none()
                            || record.manifest_version.is_none()
                        {
                            read_manifest_identity_from_dir(&object_dir)
                        } else {
                            (None, None)
                        };
                        let manifest_name = record.manifest_name.or(disk_name);
                        let manifest_version = record.manifest_version.or(disk_version);
                        return Ok(Some(ReusableObject {
                            path: object_dir,
                            object_integrity: VerifiedObjectIntegrity::new_source(
                                record.object_integrity,
                            ),
                            readonly_files: record.readonly_files,
                            clean_package_root: false,
                            no_optional_peers: record.no_optional_peers,
                            no_lifecycle_scripts: record.no_lifecycle_scripts,
                            manifest_name,
                            manifest_version,
                            verified_for: record.verified_for,
                            published_record_identity: None,
                            expected_file_count: record.expected_file_count,
                            expected_total_bytes: record.expected_total_bytes,
                        }));
                    }
                }
                // Never write `.lpm-security.json` inside `links/<key>/node_modules/<pkg>/`
                // — writing into an adopted link dir would race with metadata integrity checks.
                let (disk_name, disk_version) =
                    if record.manifest_name.is_none() || record.manifest_version.is_none() {
                        read_manifest_identity_from_dir(&adopted_dir)
                    } else {
                        (None, None)
                    };
                let manifest_name = record.manifest_name.or(disk_name);
                let manifest_version = record.manifest_version.or(disk_version);
                return Ok(Some(ReusableObject {
                    path: adopted_dir,
                    object_integrity: VerifiedObjectIntegrity::new_source(record.object_integrity),
                    readonly_files: record.readonly_files,
                    clean_package_root: record.clean_package_root,
                    no_optional_peers: record.no_optional_peers,
                    no_lifecycle_scripts: record.no_lifecycle_scripts,
                    manifest_name,
                    manifest_version,
                    verified_for: record.verified_for,
                    published_record_identity: None,
                    expected_file_count: record.expected_file_count,
                    expected_total_bytes: record.expected_total_bytes,
                }));
            }
            return Ok(None);
        }
        let mut unused_timings = ReusableObjectCheckTimings::default();
        let Some(VerifiedObjectDetails {
            integrity: mut object_integrity,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut readonly_files,
            clean_package_root,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_identity,
            pending_manifest_identity_backfill,
            mut pending_timestamp_refresh,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut expected_file_count,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut expected_total_bytes,
            loaded_from_disk_sidecar: _,
        }) = object_integrity_with_flags_or_remove_with_timings(
            &object_dir,
            "before cache reuse",
            sri,
            &mut unused_timings,
            policy,
            ObjectValidationHints::default(),
        )?
        else {
            return Ok(None);
        };
        let mut manifest_identity = manifest_identity;
        if self.file_cas.is_some() {
            match self.finish_file_cas_source(
                &object_dir,
                sri,
                has_local_source_sentinel(&object_dir),
                None,
                policy,
            )? {
                FileCasSourceFinish::Ready {
                    integrity: Some(refreshed),
                    ..
                } => object_integrity = refreshed,
                FileCasSourceFinish::Ready {
                    integrity: None, ..
                } => {}
                FileCasSourceFinish::Unusable => return Ok(None),
            }
            if manifest_identity.verified_for.is_empty() {
                manifest_identity.verified_for =
                    super::object_record::read_verified_for_sidecar(&object_dir, sri);
            }
        }
        let security_enabled = self.security_analysis_policy.is_enabled();
        drop(move_read_guard);
        if let Some(pending) = pending_manifest_identity_backfill
            && self.try_backfill_manifest_identity_locked(
                sri,
                &object_dir,
                &pending.expected_record,
                pending.manifest_name.as_deref(),
                pending.manifest_version.as_deref(),
            )
            && let Some(ts_pending) = pending_timestamp_refresh.as_mut()
            && ts_pending.expected_record == pending.expected_record
        {
            if ts_pending.expected_record.manifest_name.is_none() {
                ts_pending.expected_record.manifest_name = pending.manifest_name;
            }
            if ts_pending.expected_record.manifest_version.is_none() {
                ts_pending.expected_record.manifest_version = pending.manifest_version;
            }
        }
        if let Some(pending) = pending_timestamp_refresh {
            self.try_refresh_timestamps_locked(sri, &object_dir, &pending);
        }
        #[cfg(target_os = "linux")]
        if !readonly_files {
            match self.try_convert_writable_object_to_readonly_locked(sri, &object_dir, policy) {
                LazyReadonlyConversionOutcome::Converted { files, bytes } => {
                    readonly_files = true;
                    expected_file_count = expected_file_count.or(Some(files));
                    expected_total_bytes = expected_total_bytes.or(Some(bytes));
                }
                LazyReadonlyConversionOutcome::EvictedCorrupt => {
                    return Ok(None);
                }
                LazyReadonlyConversionOutcome::Skipped => {}
            }
        }
        self.backfill_security_cache_if_enabled(&object_dir, sri);
        Ok(Some(ReusableObject {
            path: object_dir,
            object_integrity,
            readonly_files,
            clean_package_root: clean_package_root && !security_enabled,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_name: manifest_identity.manifest_name,
            manifest_version: manifest_identity.manifest_version,
            verified_for: manifest_identity.verified_for,
            published_record_identity: None,
            expected_file_count,
            expected_total_bytes,
        }))
    }

    /// Return the reusable object and timing counters for its validation path.
    pub fn reusable_object_with_timings(
        &self,
        sri: &str,
    ) -> Result<(Option<ReusableObject>, ReusableObjectCheckTimings), LpmError> {
        self.reusable_object_with_timings_and_policy(sri, self.object_integrity_policy, None)
    }

    fn load_cached_object_meta_index_for_lookups(
        &self,
        expected_lookups: usize,
    ) -> MetaIndexLoadOutcome {
        // Avoid reading and hashing a multi-megabyte global `.index` when a
        // small project or incremental add only checks a handful of packages:
        // direct JSON sidecar reads are faster and use zero index RSS.
        // If an earlier batch in this process already loaded the live index,
        // reuse it at zero I/O cost regardless of batch size.
        const MIN_LOOKUPS_FOR_INDEX: usize = 32;
        const BYTES_PER_EXPECTED_LOOKUP: u128 = 80 * 1024;
        if self.file_cas.is_some() {
            return MetaIndexLoadOutcome::Bypassed;
        }
        let meta_dir =
            super::object_meta_index::object_meta_dir_for_objects_root(&self.paths.objects_root());
        let index_path = super::object_meta_index::object_meta_index_path(&meta_dir);
        let has_in_memory_cache = self
            .cached_object_meta_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if !has_in_memory_cache && expected_lookups < MIN_LOOKUPS_FOR_INDEX {
            return MetaIndexLoadOutcome::Bypassed;
        }
        let Some(live_stamp) =
            super::object_meta_index::SidecarFileStamp::read_path_nofollow(&index_path)
        else {
            return MetaIndexLoadOutcome::Absent;
        };
        {
            let guard = self
                .cached_object_meta_index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((cached_stamp, ref cached_idx)) = *guard
                && cached_stamp == live_stamp
            {
                return MetaIndexLoadOutcome::Loaded(Arc::clone(cached_idx));
            }
        }
        if expected_lookups < MIN_LOOKUPS_FOR_INDEX
            || (expected_lookups != usize::MAX
                && u128::from(live_stamp.size)
                    > (expected_lookups as u128).saturating_mul(BYTES_PER_EXPECTED_LOOKUP))
        {
            return MetaIndexLoadOutcome::Bypassed;
        }
        let Some((loaded_stamp, loaded_idx)) =
            super::object_meta_index::read_object_meta_index(&meta_dir)
        else {
            return MetaIndexLoadOutcome::Absent;
        };
        let arc = Arc::new(loaded_idx);
        *self
            .cached_object_meta_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((loaded_stamp, Arc::clone(&arc)));
        MetaIndexLoadOutcome::Loaded(arc)
    }

    fn record_object_meta_index_dirty(&self, object_dir: &Path) {
        if self.file_cas.is_some() {
            return;
        }
        let Some(segment) = object_dir.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let mut guard = self
            .pending_object_meta_index_updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < 16_384 || guard.contains_key(segment) {
            guard.insert(segment.to_owned(), true);
        }
    }

    fn record_object_meta_index_removal(&self, object_dir: &Path) {
        if self.file_cas.is_some() {
            return;
        }
        let Some(segment) = object_dir.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let mut guard = self
            .pending_object_meta_index_updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(segment.to_owned(), false);
    }

    pub fn has_pending_object_meta_index_updates(&self) -> bool {
        if self.file_cas.is_some() {
            return false;
        }
        !self
            .pending_object_meta_index_updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    /// Best-effort flush of pending `ObjectRecord` dirty markers into
    /// `objects/.lpm-object-meta/.index`, reading live disk sidecars under
    /// `.index.lock` so concurrent installs never overwrite newer records.
    pub fn flush_object_meta_index(&self) {
        if self.file_cas.is_some() {
            return;
        }
        let objects_root = self.paths.objects_root();
        let meta_dir = super::object_meta_index::object_meta_dir_for_objects_root(&objects_root);
        if super::fs_util::path_is_on_readonly_filesystem(&objects_root) {
            return;
        }
        #[cfg(unix)]
        if !dir_writable_for_current_user(&objects_root, false)
            || !dir_writable_for_current_user(&meta_dir, false)
        {
            return;
        }
        let updates = {
            let mut guard = self
                .pending_object_meta_index_updates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_empty() {
                return;
            }
            std::mem::take(&mut *guard)
        };
        if let Some(unflushed) =
            super::object_meta_index::merge_and_write_object_meta_index(&meta_dir, updates)
        {
            let mut guard = self
                .pending_object_meta_index_updates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (seg, upsert) in unflushed {
                if guard.len() < 16_384 || !upsert || guard.contains_key(&seg) {
                    guard.entry(seg).or_insert(upsert);
                }
            }
            return;
        }
        *self
            .cached_object_meta_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    pub fn invalidate_object_meta_index(&self) {
        if self.file_cas.is_some() {
            return;
        }
        self.pending_object_meta_index_updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        *self
            .cached_object_meta_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let meta_dir =
            super::object_meta_index::object_meta_dir_for_objects_root(&self.paths.objects_root());
        super::object_meta_index::remove_object_meta_index_best_effort(&meta_dir);
    }

    pub fn reusable_object_validation_batch(&self) -> ReusableObjectValidationBatch {
        self.reusable_object_validation_batch_with_expected_lookups(usize::MAX)
    }

    pub fn reusable_object_validation_batch_with_expected_lookups(
        &self,
        expected_lookups: usize,
    ) -> ReusableObjectValidationBatch {
        ReusableObjectValidationBatch {
            file_cas: self
                .file_cas
                .as_ref()
                .map(|_| FileCasValidationBatch::default()),
            objects_tier_hardened: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            meta_dir_verified: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(unix)]
            meta_dir_fd: Arc::new(std::sync::OnceLock::new()),
            meta_index: Arc::new(std::sync::OnceLock::new()),
            expected_lookups,
        }
    }

    pub fn reusable_object_with_timings_in_batch(
        &self,
        sri: &str,
        batch: &ReusableObjectValidationBatch,
    ) -> Result<(Option<ReusableObject>, ReusableObjectCheckTimings), LpmError> {
        self.reusable_object_with_timings_and_policy(sri, self.object_integrity_policy, Some(batch))
    }

    fn reusable_object_with_timings_and_policy(
        &self,
        sri: &str,
        policy: ObjectIntegrityPolicy,
        validation_batch: Option<&ReusableObjectValidationBatch>,
    ) -> Result<(Option<ReusableObject>, ReusableObjectCheckTimings), LpmError> {
        let total_start = std::time::Instant::now();
        let mut timings = ReusableObjectCheckTimings::default();
        let object_dir = match self.paths.object_dir(sri) {
            Ok(dir) => dir,
            Err(_) => {
                lpm_common::Sri::parse(sri)?;
                timings.total_ms = total_start.elapsed().as_millis();
                return Ok((None, timings));
            }
        };
        let move_read_guard = self
            .object_move_lock(sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let object_meta = std::fs::symlink_metadata(&object_dir);
        let object_missing = object_meta
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        let dir_verified_real = object_meta
            .as_ref()
            .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(meta));
        let (dir_mtime_nanos, dir_ctime_nanos, dir_ino, dir_nlink, dir_owner_writable) =
            object_meta
                .as_ref()
                .ok()
                .filter(|_| dir_verified_real)
                .map_or((None, None, None, None, None), |meta| {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .and_then(|d| i128::try_from(d.as_nanos()).ok());
                    #[cfg(unix)]
                    let (ctime, ino, nlink, owner_writable) = {
                        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                        let ctime = i128::from(meta.ctime())
                            .checked_mul(1_000_000_000)
                            .and_then(|s| s.checked_add(i128::from(meta.ctime_nsec())));
                        (
                            ctime,
                            Some(meta.ino()),
                            Some(meta.nlink()),
                            Some((meta.permissions().mode() & 0o200) != 0),
                        )
                    };
                    #[cfg(not(unix))]
                    let (ctime, ino, nlink, owner_writable) = (None, None, None, None);
                    (mtime, ctime, ino, nlink, owner_writable)
                });
        if object_missing && !self.try_migrate_prior_virtual_object(sri, policy)? {
            if let Some((adopted_dir, record)) =
                self.resolve_adopted_object_dir(&object_dir, sri, policy)
            {
                if self.security_analysis_policy.is_enabled() {
                    drop(move_read_guard);
                    if self.promote_adopted_object_for_security_backfill(
                        &object_dir,
                        &adopted_dir,
                        sri,
                        &record,
                    ) {
                        self.backfill_security_cache_if_enabled(&object_dir, sri);
                        let (disk_name, disk_version) = if record.manifest_name.is_none()
                            || record.manifest_version.is_none()
                        {
                            read_manifest_identity_from_dir(&object_dir)
                        } else {
                            (None, None)
                        };
                        let manifest_name = record.manifest_name.or(disk_name);
                        let manifest_version = record.manifest_version.or(disk_version);
                        timings.total_ms = total_start.elapsed().as_millis();
                        return Ok((
                            Some(ReusableObject {
                                path: object_dir,
                                object_integrity: VerifiedObjectIntegrity::new_source(
                                    record.object_integrity,
                                ),
                                readonly_files: record.readonly_files,
                                clean_package_root: false,
                                no_optional_peers: record.no_optional_peers,
                                no_lifecycle_scripts: record.no_lifecycle_scripts,
                                manifest_name,
                                manifest_version,
                                verified_for: record.verified_for,
                                published_record_identity: None,
                                expected_file_count: record.expected_file_count,
                                expected_total_bytes: record.expected_total_bytes,
                            }),
                            timings,
                        ));
                    }
                }
                let (disk_name, disk_version) =
                    if record.manifest_name.is_none() || record.manifest_version.is_none() {
                        read_manifest_identity_from_dir(&adopted_dir)
                    } else {
                        (None, None)
                    };
                let manifest_name = record.manifest_name.or(disk_name);
                let manifest_version = record.manifest_version.or(disk_version);
                timings.total_ms = total_start.elapsed().as_millis();
                return Ok((
                    Some(ReusableObject {
                        path: adopted_dir,
                        object_integrity: VerifiedObjectIntegrity::new_source(
                            record.object_integrity,
                        ),
                        readonly_files: record.readonly_files,
                        clean_package_root: record.clean_package_root,
                        no_optional_peers: record.no_optional_peers,
                        no_lifecycle_scripts: record.no_lifecycle_scripts,
                        manifest_name,
                        manifest_version,
                        verified_for: record.verified_for,
                        published_record_identity: None,
                        expected_file_count: record.expected_file_count,
                        expected_total_bytes: record.expected_total_bytes,
                    }),
                    timings,
                ));
            }
            timings.missing_count = 1;
            timings.total_ms = total_start.elapsed().as_millis();
            return Ok((None, timings));
        }
        let mut hints = ObjectValidationHints {
            dir_verified_real,
            dir_mtime_nanos,
            dir_ctime_nanos,
            dir_ino,
            dir_nlink,
            dir_owner_writable,
            tier_already_hardened: false,
            meta_parent_verified: false,
            #[cfg(unix)]
            meta_dir_fd: None,
            indexed_record: None,
        };
        if let Some(batch) = validation_batch {
            use std::sync::atomic::Ordering;
            if batch.objects_tier_hardened.load(Ordering::Acquire) {
                hints.tier_already_hardened = true;
            } else {
                harden_tier_of(&object_dir, "objects")?;
                batch.objects_tier_hardened.store(true, Ordering::Release);
                hints.tier_already_hardened = true;
            }
            if batch.meta_dir_verified.load(Ordering::Acquire) {
                hints.meta_parent_verified = true;
            } else if object_record_path(&object_dir).is_ok_and(|p| parent_is_real_dir(&p)) {
                batch.meta_dir_verified.store(true, Ordering::Release);
                hints.meta_parent_verified = true;
            }
            if hints.meta_parent_verified
                && self.file_cas.is_none()
                && matches!(policy, ObjectIntegrityPolicy::Source)
                && let Some(segment) = object_dir.file_name().and_then(|n| n.to_str())
            {
                hints.indexed_record = batch.lookup_verified_record(self, &object_dir, segment);
            }
            #[cfg(unix)]
            if hints.meta_parent_verified {
                use std::os::fd::AsRawFd as _;
                let cached = batch
                    .meta_dir_fd
                    .get_or_init(|| super::object_record::open_meta_dir_fd(&object_dir));
                hints.meta_dir_fd = cached.as_ref().map(|fd| fd.as_raw_fd());
            }
        }
        let Some(VerifiedObjectDetails {
            integrity: mut object_integrity,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut readonly_files,
            clean_package_root,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_identity,
            pending_manifest_identity_backfill,
            mut pending_timestamp_refresh,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut expected_file_count,
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            mut expected_total_bytes,
            loaded_from_disk_sidecar,
        }) = object_integrity_with_flags_or_remove_with_timings(
            &object_dir,
            "before cache reuse",
            sri,
            &mut timings,
            policy,
            hints,
        )?
        else {
            if timings.removed_count > 0 {
                self.record_object_meta_index_removal(&object_dir);
            }
            timings.total_ms = total_start.elapsed().as_millis();
            return Ok((None, timings));
        };
        if loaded_from_disk_sidecar
            && validation_batch.is_some_and(|batch| !batch.bypassed_meta_index(self))
        {
            self.record_object_meta_index_dirty(&object_dir);
        }
        let mut manifest_identity = manifest_identity;
        if self.file_cas.is_some() {
            match self.finish_file_cas_source_with_timings(
                &object_dir,
                sri,
                has_local_source_sentinel(&object_dir),
                policy,
                FileCasFinishContext {
                    prepared: None,
                    reuse_timings: Some(&mut timings),
                    validation_batch,
                    holds_adopt_write_lock: false,
                },
            )? {
                FileCasSourceFinish::Ready {
                    integrity: Some(refreshed),
                    ..
                } => object_integrity = refreshed,
                FileCasSourceFinish::Ready {
                    integrity: None, ..
                } => {}
                FileCasSourceFinish::Unusable => {
                    timings.removed_count = timings.removed_count.saturating_add(1);
                    timings.total_ms = total_start.elapsed().as_millis();
                    return Ok((None, timings));
                }
            }
            if manifest_identity.verified_for.is_empty() {
                manifest_identity.verified_for =
                    super::object_record::read_verified_for_sidecar(&object_dir, sri);
            }
        }
        let security_enabled = self.security_analysis_policy.is_enabled();
        drop(move_read_guard);
        if let Some(pending) = pending_manifest_identity_backfill
            && self.try_backfill_manifest_identity_locked(
                sri,
                &object_dir,
                &pending.expected_record,
                pending.manifest_name.as_deref(),
                pending.manifest_version.as_deref(),
            )
            && let Some(ts_pending) = pending_timestamp_refresh.as_mut()
            && ts_pending.expected_record == pending.expected_record
        {
            if ts_pending.expected_record.manifest_name.is_none() {
                ts_pending.expected_record.manifest_name = pending.manifest_name;
            }
            if ts_pending.expected_record.manifest_version.is_none() {
                ts_pending.expected_record.manifest_version = pending.manifest_version;
            }
        }
        if let Some(pending) = pending_timestamp_refresh {
            self.try_refresh_timestamps_locked(sri, &object_dir, &pending);
        }
        #[cfg(target_os = "linux")]
        if !readonly_files {
            match self.try_convert_writable_object_to_readonly_locked(sri, &object_dir, policy) {
                LazyReadonlyConversionOutcome::Converted { files, bytes } => {
                    readonly_files = true;
                    expected_file_count = expected_file_count.or(Some(files));
                    expected_total_bytes = expected_total_bytes.or(Some(bytes));
                }
                LazyReadonlyConversionOutcome::EvictedCorrupt => {
                    self.record_object_meta_index_removal(&object_dir);
                    timings.removed_count = timings.removed_count.saturating_add(1);
                    timings.total_ms = total_start.elapsed().as_millis();
                    return Ok((None, timings));
                }
                LazyReadonlyConversionOutcome::Skipped => {}
            }
        }
        self.backfill_security_cache_if_enabled(&object_dir, sri);
        timings.total_ms = total_start.elapsed().as_millis();
        Ok((
            Some(ReusableObject {
                path: object_dir,
                object_integrity,
                readonly_files,
                clean_package_root: clean_package_root && !security_enabled,
                no_optional_peers,
                no_lifecycle_scripts,
                manifest_name: manifest_identity.manifest_name,
                manifest_version: manifest_identity.manifest_version,
                verified_for: manifest_identity.verified_for,
                published_record_identity: None,
                expected_file_count,
                expected_total_bytes,
            }),
            timings,
        ))
    }

    /// Extract the supplied tarball bytes into
    /// `objects/<algo>-<hex>/`, optionally run behavioral security analysis,
    /// and atomically rename into place. Idempotent: returns the existing
    /// object dir if it's already populated.
    ///
    /// Atomic via the standard `dir.with_extension(tmp.<pid>.<tid>)` →
    /// `rename` pattern. `.integrity` and, when source analysis is enabled,
    /// `.lpm-security.json` are staged inside the tmp dir before the rename.
    ///
    /// When enabled, behavioral security analysis lives next to the OBJECT,
    /// not next to each link entry — the analysis is a property of the
    /// content bytes, so link entries sharing a `source_sri` share the
    /// result. This matches v1's placement at
    /// `<HOME>/.lpm/store/v1/<pkg>/<version>/.lpm-security.json`.
    ///
    /// Uses the fused extractor+analyzer path:
    /// `PackageAnalyzer::should_scan` filters scannable source entries
    /// during the tar walk, and the inspector closure feeds their
    /// bytes into the analyzer while still in the extractor's write
    /// buffer. Eliminates the post-extract directory walk and the
    /// per-source-file disk re-read of the unfused path.
    pub fn extract_object(&self, sri: &str, tarball_data: &[u8]) -> Result<PathBuf, LpmError> {
        Ok(self.extract_object_with_timings(sri, tarball_data)?.0)
    }

    /// Extract an owned in-memory tarball into `objects/<sri>`, allowing
    /// `lpm-extractor` to release the compressed bytes before tar walking and
    /// route contended >16 MiB decodes through the parallel pipelined fallback.
    pub fn extract_object_from_owned_bytes(
        &self,
        sri: &str,
        tarball_data: Vec<u8>,
    ) -> Result<PathBuf, LpmError> {
        self.extract_object_from_input_with_policy(
            sri,
            TarballInput::OwnedBytes(tarball_data),
            self.object_integrity_policy,
        )
        .map(|(object, _)| object.path)
    }

    /// Same as [`Self::extract_object`] plus a [`StageTimings`]
    /// breakdown. Used by the install pipeline so `lpm install --json`
    /// keeps emitting an extract / security / finalize split under v2
    /// mode that's shape-compatible with the v1 telemetry. On the
    /// store-hit fast path every field is zero.
    pub fn extract_object_with_timings(
        &self,
        sri: &str,
        tarball_data: &[u8],
    ) -> Result<(PathBuf, StageTimings), LpmError> {
        self.extract_object_with_timings_and_policy(sri, tarball_data, self.object_integrity_policy)
            .map(|(object, timings)| (object.path, timings))
    }

    /// Same as [`Self::extract_object_with_timings`], but returns the
    /// fresh object handle produced by this extraction. Install's
    /// event-driven v2 linker uses this only for the immediate fresh
    /// link-entry populate, avoiding a second object validation pass.
    pub fn extract_object_with_timings_and_fresh_integrity(
        &self,
        sri: &str,
        tarball_data: &[u8],
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        self.extract_object_with_timings_and_policy(sri, tarball_data, self.object_integrity_policy)
    }

    /// Extract a tarball file while verifying its integrity in a single pass
    /// without materializing the compressed bytes in memory.
    pub fn extract_object_from_file(
        &self,
        tarball_path: &Path,
        expected_integrity: &str,
    ) -> Result<(PathBuf, StageTimings), LpmError> {
        self.extract_object_from_file_returning_object(tarball_path, expected_integrity)
            .map(|(object, timings)| (object.path, timings))
    }

    /// Extract a tarball from `tarball_path` and return the resulting
    /// [`ExtractedObject`] (including any seeded `verified_for` coordinates).
    pub fn extract_object_from_file_returning_object(
        &self,
        tarball_path: &Path,
        expected_integrity: &str,
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        let (file, _) =
            lpm_common::open_regular_file_nonblocking(tarball_path).map_err(LpmError::Io)?;
        self.extract_object_from_file_handle_returning_object(file, expected_integrity, None)
    }

    /// Extract a tarball from an already-open regular file while verifying
    /// `expected_integrity` over the exact bytes read into extraction (or on a
    /// store hit, verifying the open file handle in a single streaming pass).
    pub fn extract_object_from_file_handle(
        &self,
        file: std::fs::File,
        expected_integrity: &str,
        max_compressed_size: Option<u64>,
    ) -> Result<(PathBuf, StageTimings), LpmError> {
        self.extract_object_from_file_handle_returning_object(
            file,
            expected_integrity,
            max_compressed_size,
        )
        .map(|(object, timings)| (object.path, timings))
    }

    fn extract_object_from_file_handle_returning_object(
        &self,
        mut file: std::fs::File,
        expected_integrity: &str,
        max_compressed_size: Option<u64>,
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        use std::io::Seek as _;

        let metadata = file.metadata().map_err(LpmError::Io)?;
        if !metadata.is_file() {
            return Err(LpmError::Store(
                "tarball input must be a regular file".into(),
            ));
        }
        if let Some(limit) = max_compressed_size
            && metadata.len() > limit
        {
            return Err(LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "file is {} bytes; exceeds local-tarball ceiling of {limit} bytes",
                    metadata.len(),
                ),
            )));
        }
        file.rewind().map_err(LpmError::Io)?;

        // Validate expected integrity format up front before creating any staging directory.
        let _expected = Integrity::parse(expected_integrity)?;
        let object_dir = self.paths.object_dir(expected_integrity)?;
        let size_limit = max_compressed_size.unwrap_or(u64::MAX);

        if let Some(object) = self.reusable_object_for_extraction(
            &object_dir,
            expected_integrity,
            self.object_integrity_policy,
        )? {
            let size_limited = SizeLimitedReader::new(tarball_file_reader(file), size_limit);
            let mut hashing_reader =
                HashingReader::for_expected_integrity(size_limited, Some(expected_integrity))?;
            std::io::copy(&mut hashing_reader, &mut std::io::sink()).map_err(LpmError::Io)?;
            Self::verify_streamed_integrity(Some(expected_integrity), &hashing_reader)?;
            return Ok((object, StageTimings::default()));
        }

        let use_hybrid_buffered = lpm_extractor::file_fits_buffered_extraction(&file);
        let tmp_dir = self.create_object_staging_dir(&object_dir)?;
        let _cleanup = RemoveStagingOnDrop(tmp_dir.clone());
        let size_limited = SizeLimitedReader::new(tarball_file_reader(file), size_limit);
        let mut hashing_reader =
            HashingReader::for_expected_integrity(size_limited, Some(expected_integrity))?;
        let tarball_input = TarballInput::LocalFile {
            reader: &mut hashing_reader,
            expected_integrity: Some(expected_integrity),
            use_hybrid_buffered,
        };
        let (streamed_integrities, prepared_cas, timings, _) = self.extract_input_into_staging(
            tarball_input,
            &tmp_dir,
            Some((&object_dir, expected_integrity)),
            self.object_integrity_policy,
        )?;
        self.publish_staged_object(
            &tmp_dir,
            object_dir,
            expected_integrity,
            self.object_integrity_policy,
            streamed_integrities,
            prepared_cas,
            timings,
        )
    }

    /// Extract a tarball from an already-open regular file whose integrity was
    /// computed by the caller on the same file descriptor, re-verifying the
    /// extracted bytes inline so concurrent in-place writes cannot poison the store.
    pub fn extract_object_from_verified_file(
        &self,
        file: std::fs::File,
        verified_sri: &str,
        max_compressed_size: Option<u64>,
    ) -> Result<(PathBuf, StageTimings), LpmError> {
        self.extract_object_from_file_handle(file, verified_sri, max_compressed_size)
    }

    /// Extract a downloaded file-backed tarball and return the fresh object
    /// proof used by same-task link population. The caller must supply the
    /// SHA-512 SRI computed while writing this exact file. The object key is
    /// therefore canonical, independent of the declaration's algorithm.
    pub fn extract_object_from_file_with_fresh_integrity(
        &self,
        tarball_path: &Path,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        self.extract_object_from_file_with_fresh_integrity_timed(
            tarball_path,
            canonical_sri,
            expected_integrity,
        )
        .map(|(object, sri, timings, _)| (object, sri, timings))
    }

    /// File-backed extraction with the integrity-verification wall time.
    pub fn extract_object_from_file_with_fresh_integrity_timed(
        &self,
        tarball_path: &Path,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
    ) -> Result<(ExtractedObject, String, StageTimings, u128), LpmError> {
        if Integrity::parse(canonical_sri)?.algorithm != HashAlgorithm::Sha512 {
            return Err(LpmError::InvalidIntegrity(
                "virtual-store object identity must use sha512".to_string(),
            ));
        }
        let expected = expected_integrity
            .filter(|expected| *expected != canonical_sri)
            .map(lpm_common::Sri::parse)
            .transpose()?;
        let verification_start = std::time::Instant::now();
        if let Some(expected) = &expected {
            if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(canonical_sri)?;
                expected.verify_integrity(&computed)?;
            } else {
                expected.verify_file(tarball_path)?;
            }
        }
        let verification_ms = verification_start.elapsed().as_millis();
        let file = std::fs::File::open(tarball_path).map_err(LpmError::Io)?;
        let (object, timings) = self.extract_object_from_input_with_policy(
            canonical_sri,
            TarballInput::File(tarball_file_reader(file)),
            self.object_integrity_policy,
        )?;
        Ok((object, canonical_sri.to_string(), timings, verification_ms))
    }

    /// In-memory extraction with the integrity-verification wall time.
    ///
    /// Mirrors [`Self::extract_object_from_file_with_fresh_integrity_timed`] for
    /// small tarballs kept in bounded memory to avoid temp-file creation overhead.
    pub fn extract_object_from_bytes_with_fresh_integrity_timed(
        &self,
        tarball_bytes: &[u8],
        canonical_sri: &str,
        expected_integrity: Option<&str>,
    ) -> Result<(ExtractedObject, String, StageTimings, u128), LpmError> {
        if Integrity::parse(canonical_sri)?.algorithm != HashAlgorithm::Sha512 {
            return Err(LpmError::InvalidIntegrity(
                "virtual-store object identity must use sha512".to_string(),
            ));
        }
        let expected = expected_integrity
            .filter(|expected| *expected != canonical_sri)
            .map(lpm_common::Sri::parse)
            .transpose()?;
        let verification_start = std::time::Instant::now();
        if let Some(expected) = &expected {
            if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(canonical_sri)?;
                expected.verify_integrity(&computed)?;
            } else {
                expected.verify(tarball_bytes)?;
            }
        }
        let verification_ms = verification_start.elapsed().as_millis();
        let (object, timings) = self.extract_object_from_input_with_policy(
            canonical_sri,
            TarballInput::Bytes(tarball_bytes),
            self.object_integrity_policy,
        )?;
        Ok((object, canonical_sri.to_string(), timings, verification_ms))
    }

    /// Owned-buffer variant of [`Self::extract_object_from_bytes_with_fresh_integrity_timed`]
    /// that drops the compressed `Vec<u8>` immediately after `libdeflate`
    /// finishes, before the tar file-write walk begins.
    pub fn extract_object_from_owned_bytes_with_fresh_integrity_timed(
        &self,
        tarball_bytes: Vec<u8>,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
    ) -> Result<(ExtractedObject, String, StageTimings, u128), LpmError> {
        if Integrity::parse(canonical_sri)?.algorithm != HashAlgorithm::Sha512 {
            return Err(LpmError::InvalidIntegrity(
                "virtual-store object identity must use sha512".to_string(),
            ));
        }
        let expected = expected_integrity
            .filter(|expected| *expected != canonical_sri)
            .map(lpm_common::Sri::parse)
            .transpose()?;
        let verification_start = std::time::Instant::now();
        if let Some(expected) = &expected {
            if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(canonical_sri)?;
                expected.verify_integrity(&computed)?;
            } else {
                expected.verify(&tarball_bytes)?;
            }
        }
        let verification_ms = verification_start.elapsed().as_millis();
        let (object, timings) = self.extract_object_from_input_with_policy(
            canonical_sri,
            TarballInput::OwnedBytes(tarball_bytes),
            self.object_integrity_policy,
        )?;
        Ok((object, canonical_sri.to_string(), timings, verification_ms))
    }

    /// Whether this store configuration supports fused cold extraction
    /// straight into `links/<graph-key>/node_modules/<pkg>` (independent of
    /// per-package spec checks).
    pub fn fused_cold_extract_supported(&self) -> bool {
        !self.force_reverify
            && !self.readonly_hardlink_objects
            && self.uses_direct_link_rename()
            && self.file_cas.is_none()
            && self.object_integrity_policy == ObjectIntegrityPolicy::Source
            && !self.security_analysis_policy.is_enabled()
            && self
                .migration_paths
                .as_ref()
                .is_none_or(|prior| !super::integrity::is_real_directory(&prior.objects_root()))
    }

    /// Whether `spec` is eligible for fused cold extraction straight into
    /// `links/<graph-key>/node_modules/<pkg>`.
    pub fn can_fuse_cold_extract(&self, spec: &FusedLinkSpec) -> bool {
        self.fused_cold_extract_supported()
            && !spec.graph_key.is_unshared()
            && !spec
                .deps
                .iter()
                .any(|dep| dep.local == spec.graph_key.name())
    }

    /// Fused cold extraction from owned in-memory tarball bytes straight into
    /// `links/<graph-key>/` when eligible, falling back transparently to
    /// standard object extraction when contended, scripted, or already present.
    pub fn extract_and_populate_link_from_owned_bytes_timed(
        &self,
        tarball_bytes: Vec<u8>,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
        spec: &FusedLinkSpec,
    ) -> Result<FusedExtractResult, LpmError> {
        if Integrity::parse(canonical_sri)?.algorithm != HashAlgorithm::Sha512 {
            return Err(LpmError::InvalidIntegrity(
                "virtual-store object identity must use sha512".to_string(),
            ));
        }
        let expected = expected_integrity
            .filter(|expected| *expected != canonical_sri)
            .map(lpm_common::Sri::parse)
            .transpose()?;
        let verification_start = std::time::Instant::now();
        if let Some(expected) = &expected {
            if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(canonical_sri)?;
                expected.verify_integrity(&computed)?;
            } else {
                expected.verify(&tarball_bytes)?;
            }
        }
        let integrity_ms = verification_start.elapsed().as_millis();
        self.extract_and_populate_fused_input(
            canonical_sri,
            TarballInput::OwnedBytes(tarball_bytes),
            spec,
            integrity_ms,
        )
    }

    /// Fused cold extraction from a spooled tarball file straight into
    /// `links/<graph-key>/` when eligible, falling back transparently to
    /// standard object extraction when contended, scripted, or already present.
    pub fn extract_and_populate_link_from_file_timed(
        &self,
        tarball_path: &Path,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
        spec: &FusedLinkSpec,
    ) -> Result<FusedExtractResult, LpmError> {
        if Integrity::parse(canonical_sri)?.algorithm != HashAlgorithm::Sha512 {
            return Err(LpmError::InvalidIntegrity(
                "virtual-store object identity must use sha512".to_string(),
            ));
        }
        let expected = expected_integrity
            .filter(|expected| *expected != canonical_sri)
            .map(lpm_common::Sri::parse)
            .transpose()?;
        let verification_start = std::time::Instant::now();
        if let Some(expected) = &expected {
            if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(canonical_sri)?;
                expected.verify_integrity(&computed)?;
            } else {
                expected.verify_file(tarball_path)?;
            }
        }
        let integrity_ms = verification_start.elapsed().as_millis();
        let file = std::fs::File::open(tarball_path).map_err(LpmError::Io)?;
        self.extract_and_populate_fused_input(
            canonical_sri,
            TarballInput::File(tarball_file_reader(file)),
            spec,
            integrity_ms,
        )
    }

    fn extract_and_populate_fused_input(
        &self,
        sri: &str,
        tarball_input: TarballInput<'_>,
        spec: &FusedLinkSpec,
        integrity_ms: u128,
    ) -> Result<FusedExtractResult, LpmError> {
        if !self.can_fuse_cold_extract(spec) {
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        }

        let object_dir = self.paths.object_dir(sri)?;
        let final_dir = self.paths.link_dir(&spec.graph_key);
        let try_reusable_without_extract = || -> Option<FusedExtractResult> {
            let reusable = self
                .reusable_object_with_policy(sri, self.object_integrity_policy)
                .ok()
                .flatten()?;
            Some(FusedExtractResult {
                object: ExtractedObject {
                    path: object_dir.clone(),
                    source_sri: sri.to_string(),
                    object_integrity: FreshObjectIntegrity::new(reusable.object_integrity),
                    published_record: None,
                    published_record_identity: None,
                    manifest_name: reusable.manifest_name,
                    manifest_version: reusable.manifest_version,
                    verified_for: reusable.verified_for,
                },
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings: StageTimings::default(),
                integrity_ms,
            })
        };
        if final_dir.symlink_metadata().is_ok()
            || super::integrity::is_real_directory(&object_dir)
            || super::object_record::has_object_record(&object_dir)
        {
            if let Some(reused) = try_reusable_without_extract() {
                return Ok(reused);
            }
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        }

        let total_link_start = std::time::Instant::now();
        let build_lock_start = std::time::Instant::now();
        let entry_lock = self.acquire_build_entry_lock(&spec.graph_key.digest_hex())?;
        let build_lock_wait_ns = nanos_between(build_lock_start, std::time::Instant::now());
        if final_dir.symlink_metadata().is_ok() {
            drop(entry_lock);
            if let Some(reused) = try_reusable_without_extract() {
                return Ok(reused);
            }
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        }

        // Strict canonical lock order:
        // `build_entry_lock(own) -> object_move_lock(sri) -> adopt_process_lock(sri)`
        let Ok(move_write_guard) = self.object_move_lock(sri).try_write() else {
            drop(entry_lock);
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        };
        let Some(adopt_process_lock) = self.try_acquire_object_adopt_lock(sri).ok().flatten()
        else {
            drop(move_write_guard);
            drop(entry_lock);
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        };
        if super::integrity::is_real_directory(&object_dir)
            || super::object_record::has_object_record(&object_dir)
        {
            drop(adopt_process_lock);
            drop(move_write_guard);
            drop(entry_lock);
            if let Some(reused) = try_reusable_without_extract() {
                return Ok(reused);
            }
            let (object, stage_timings) = self.extract_object_from_input_with_policy(
                sri,
                tarball_input,
                self.object_integrity_policy,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        }

        if let Some(parent) = final_dir.parent() {
            ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store links dir: {e}"))
            })?;
        }
        let tmp_dir = tmp_sibling(&final_dir);
        if tmp_dir.exists() {
            let _ = lpm_common::remove_path_entry(&tmp_dir);
        }
        if let Err(e) = create_tmp_dir_locked(&tmp_dir) {
            if e.kind() == std::io::ErrorKind::NotFound
                && let Some(parent) = final_dir.parent()
            {
                invalidate_hardened_store_tier(parent);
                ensure_store_tier_dir_locked_once(parent).map_err(|err| {
                    LpmError::Store(format!("failed to create virtual-store links dir: {err}"))
                })?;
                create_tmp_dir_locked(&tmp_dir).map_err(|err| {
                    LpmError::Store(format!(
                        "failed to create virtual-store tmp staging dir: {err}"
                    ))
                })?;
            } else {
                return Err(LpmError::Store(format!(
                    "failed to create virtual-store tmp staging dir: {e}"
                )));
            }
        }
        #[cfg(windows)]
        if let Ok(dir) = cap_std::fs::Dir::open_ambient_dir(&tmp_dir, cap_std::ambient_authority())
        {
            let _ = lpm_common::owner_only::protect_owner_only_directory(&dir);
        }
        let _tmp_cleanup = RemoveStagingOnDrop(tmp_dir.clone());

        let node_modules = tmp_dir.join(LINK_NODE_MODULES);
        std::fs::create_dir_all(&node_modules).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store link node_modules at {}: {e}",
                node_modules.display()
            ))
        })?;
        let pkg_dir = node_modules.join(spec.graph_key.name());
        if let Some(parent) = pkg_dir.parent()
            && parent != node_modules
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                LpmError::Store(format!(
                    "failed to create virtual-store link package parent at {}: {e}",
                    parent.display()
                ))
            })?;
        }
        // Create `pkg_dir` at 0o700 so `lpm-extractor` enables private staging
        // and permissions match `objects/<sri>` identically.
        create_tmp_dir_locked(&pkg_dir).map_err(|e| {
            LpmError::Store(format!(
                "failed to create fused package staging dir at {}: {e}",
                pkg_dir.display()
            ))
        })?;

        let clone_started_nanos = populate_window_start_nanos();
        let (staged, prepared_cas, mut stage_timings, _) = self.extract_input_into_staging(
            tarball_input,
            &pkg_dir,
            Some((&object_dir, sri)),
            ObjectIntegrityPolicy::Source,
        )?;

        let is_scriptless_and_no_skills = pkg_dir.join("skills").symlink_metadata().is_err()
            && super::warm_index::inspect_package_manifest_is_scriptless(&pkg_dir)
                .is_some_and(|(scriptless, _)| scriptless);

        if !is_scriptless_and_no_skills {
            // Package has lifecycle scripts or `skills/`: move `pkg_dir` to an
            // `objects/` staging dir and delegate to standard `publish_staged_object`
            // without re-extracting the archive.
            if let Some(parent) = object_dir.parent() {
                ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                    LpmError::Store(format!("failed to create virtual-store objects dir: {e}"))
                })?;
            }
            let objects_tmp = tmp_sibling(&object_dir);
            let _objects_tmp_cleanup = RemoveStagingOnDrop(objects_tmp.clone());
            let mut moved_to_objects = true;
            let mut copied_meta = None;
            if let Err(err) = rename_entry_with_retry(&pkg_dir, &objects_tmp, &[5, 15, 50]) {
                moved_to_objects = false;
                #[cfg(target_os = "linux")]
                if err.kind() == std::io::ErrorKind::CrossesDevices
                    && super::fs_util::linux_copy::statfs_type_cached(self.paths.root())
                        != Some(super::fs_util::linux_copy::OVERLAYFS_SUPER_MAGIC)
                {
                    self.linux_direct_link_rename_exdev
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let _ = err;
                create_tmp_dir_locked(&objects_tmp).map_err(|e| {
                    LpmError::Store(format!(
                        "failed to create fallback object staging dir at {}: {e}",
                        objects_tmp.display()
                    ))
                })?;
                copied_meta = materialize_into_with_integrity(
                    &pkg_dir,
                    &objects_tmp,
                    false,
                    false,
                    !self.uses_serialized_volume_metadata(),
                )?;
            }
            let staged_for_publish = if moved_to_objects {
                staged
            } else {
                let meta = match copied_meta {
                    Some(digests) => digests,
                    None => compute_tree_metadata_integrities(&objects_tmp)?,
                };
                StagedTreeDigests {
                    integrities: TreeIntegrities {
                        content: staged.integrities.content,
                        metadata: meta.metadata,
                        metadata_no_ctime: meta.metadata_no_ctime,
                        stats: staged.integrities.stats,
                        content_schema: staged.integrities.content_schema,
                    },
                    clone_preserved: None,
                    structural_window: None,
                    readonly_files: false,
                    clean_package_root: false,
                    root_package_json: staged.root_package_json,
                    has_root_binding_gyp: staged.has_root_binding_gyp,
                    has_bundled_node_modules: staged.has_bundled_node_modules,
                    tree_content_digest: staged.tree_content_digest,
                    expected_file_count: staged.expected_file_count,
                    expected_total_bytes: staged.expected_total_bytes,
                    package_json_ino: None,
                    package_json_mtime_nanos: None,
                }
            };
            drop(adopt_process_lock);
            drop(move_write_guard);
            drop(entry_lock);
            let (object, stage_timings) = self.publish_staged_object(
                &objects_tmp,
                object_dir,
                sri,
                ObjectIntegrityPolicy::Source,
                staged_for_publish,
                prepared_cas,
                stage_timings,
            )?;
            return Ok(FusedExtractResult {
                object,
                link_entry: None,
                source_sri: sri.to_string(),
                stage_timings,
                integrity_ms,
            });
        }

        // Scriptless Source-policy package: write `<sri>.json` ONCE already
        // pointing at `links/<key>/node_modules/<pkg>`, create sibling symlinks
        // + single combined `.lpm-link-meta.json`, and atomically publish
        // `tmp_dir` → `final_dir`.
        let _fused_materialize_span =
            tracing::debug_span!(target: "lpm_install_timeline", "link_materialize").entered();
        let populate_start = std::time::Instant::now();
        let StagedTreeDigests {
            integrities: streamed_integrities,
            clone_preserved,
            root_package_json,
            ..
        } = staged;
        let (fused_manifest_name, fused_manifest_version) = root_package_json
            .as_deref()
            .map_or((None, None), parse_manifest_identity_from_bytes);
        let stats = streamed_integrities.stats;
        stage_timings.file_count = stats.file_count;
        stage_timings.dir_count = stats.dir_count;
        stage_timings.symlink_count = stats.symlink_count;
        stage_timings.unpacked_bytes = stats.unpacked_bytes;

        let object_identity = source_object_integrity(sri);
        let mut adopted_record = ObjectRecord::new(
            sri,
            object_identity.clone(),
            super::integrity::TreeSnapshot::of_object_tree(&streamed_integrities)
                .with_clone_preserved(clone_preserved.clone()),
        )
        .with_manifest_name(fused_manifest_name.clone())
        .with_manifest_version(fused_manifest_version.clone());
        if let Some(coord) = self.verified_coordinate.as_deref() {
            adopted_record.add_verified_for(&coord.0, &coord.1);
        }
        adopted_record.adopted_link_pkg_dir = Some(format!(
            "{LINKS_DIR}/{}/{LINK_NODE_MODULES}/{}",
            spec.graph_key.dir_name(),
            spec.graph_key.name()
        ));
        adopted_record.adopted_link_graph_key_digest = Some(spec.graph_key.digest_hex());
        if let Some(parent) = object_dir.parent() {
            ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store objects dir: {e}"))
            })?;
        }
        let mut prepared_record = write_object_record_before_publish(&object_dir, &adopted_record)?;
        let mut replaced_plain_record = None;
        if !prepared_record.was_created()
            && !super::integrity::is_real_directory(&object_dir)
            && let Some(existing) =
                read_object_record(&object_dir).filter(|r| r.adopted_link_pkg_dir.is_none())
        {
            // A concurrent non-fused publisher created a plain `<sri>.json`
            // before its rename (or crashed) while we hold the exclusive adopt
            // lock and no `objects/<sri>` directory exists yet. Claim adoption
            // atomically so sibling keys for this SRI can always resolve it,
            // saving the plain record so rollback restores it instead of
            // leaving a blocked publisher without its pre-publish record.
            prepared_record = replace_object_record_prepared(&object_dir, &adopted_record)?;
            replaced_plain_record = Some(existing);
        }
        let did_adopt = prepared_record.was_created();

        struct FusedAdoptedRecordGuard<'a> {
            object_dir: &'a Path,
            prepared: &'a super::object_record::PreparedObjectRecord,
            replaced_plain_record: Option<ObjectRecord>,
            armed: bool,
        }
        impl Drop for FusedAdoptedRecordGuard<'_> {
            fn drop(&mut self) {
                if self.armed && !self.object_dir.exists() && self.prepared.created_record_intact()
                {
                    if let Some(original) = self.replaced_plain_record.as_ref() {
                        let _ = replace_object_record(self.object_dir, original);
                    } else {
                        remove_object_record_best_effort(self.object_dir);
                    }
                }
            }
        }
        let mut record_guard = FusedAdoptedRecordGuard {
            object_dir: &object_dir,
            prepared: &prepared_record,
            replaced_plain_record,
            armed: did_adopt,
        };

        let symlink_start = std::time::Instant::now();
        let mut ensured_scopes: std::collections::HashSet<&str> = std::collections::HashSet::new();
        #[cfg(unix)]
        let open_node_modules_fd = if !spec.deps.is_empty() {
            open_dir_nofollow_cloexec(&node_modules).ok()
        } else {
            None
        };
        for dep in &spec.deps {
            #[cfg(unix)]
            if let Some(ref dir_fd) = open_node_modules_fd {
                create_sibling_symlink_at(
                    dir_fd,
                    &node_modules,
                    dep,
                    &spec.graph_key,
                    &mut ensured_scopes,
                )?;
                continue;
            }
            create_sibling_symlink(&node_modules, dep, &spec.graph_key, &mut ensured_scopes)?;
        }
        #[cfg(unix)]
        drop(open_node_modules_fd);
        let symlink_ms = symlink_start.elapsed().as_millis();

        let snapshot_start = std::time::Instant::now();
        let populated_after_nanos =
            (self.records_clone_change_times() && self.trusts_clone_guards() && did_adopt)
                .then_some(clone_started_nanos);
        let embedded_snapshot = build_link_tree_snapshot_with_fine_ctime(
            &pkg_dir,
            &TreeIntegrities {
                content: object_identity.clone(),
                metadata: streamed_integrities.metadata,
                metadata_no_ctime: streamed_integrities.metadata_no_ctime,
                stats: ObjectTreeStats::default(),
                content_schema: TreeContentSchema::SequentialV1,
            },
            self.clone_trust().non_racy_guard,
            populated_after_nanos,
            did_adopt,
        );
        let snapshot_ms = snapshot_start.elapsed().as_millis();

        let sidecar_dir_relpath = self.paths.relative_object_path(sri)?;
        let mut deps_meta: Vec<LinkMetaDep> = Vec::with_capacity(spec.deps.len());
        for dep in &spec.deps {
            deps_meta.push(dep.clone().into_meta_dep());
        }
        let mut sidecar = LinkMeta::new(
            &spec.graph_key,
            sri,
            &sidecar_dir_relpath,
            deps_meta,
            Arc::clone(&spec.platform),
        )
        .with_tree_snapshot(Some(embedded_snapshot));
        let sidecar_start = std::time::Instant::now();
        let snapshot_is_embedded = sidecar.write_to_with_snapshot_fallback(&tmp_dir, true)?;
        let sidecar_ms = sidecar_start.elapsed().as_millis();

        let rename_start = std::time::Instant::now();
        rename_entry_with_retry(&tmp_dir, &final_dir, &[5, 15, 50, 150]).map_err(|e| {
            LpmError::Store(format!(
                "failed to atomically install fused virtual-store link entry at {}: {e}",
                final_dir.display()
            ))
        })?;
        let renamed = std::time::Instant::now();
        let rename_ms = renamed.duration_since(rename_start).as_millis();
        record_guard.armed = false;
        drop(record_guard);

        let mut adopted_record_ok = did_adopt;
        let mut published_record_identity = did_adopt
            .then(|| prepared_record.created_identity())
            .flatten();
        if did_adopt
            && !super::integrity::is_real_directory(&object_dir)
            && !prepared_record.created_record_intact()
        {
            match replace_object_record_with_identity(&object_dir, &adopted_record) {
                Ok(id) => {
                    published_record_identity = id;
                }
                Err(_) => {
                    adopted_record_ok = false;
                    published_record_identity = None;
                }
            }
        }

        // Capture publication stamps while still holding `entry_lock`,
        // `move_write_guard`, and `adopt_process_lock` so the captured
        // `object_record_stamp` and entry stamps reflect our verified state
        // before any concurrent process can mutate or adopt `sri`.
        self.queue_cold_warm_link_entry(
            &spec.graph_key,
            &final_dir,
            sri,
            &spec.deps,
            true,
            adopted_record_ok,
            snapshot_is_embedded,
        );
        drop(adopt_process_lock);
        drop(move_write_guard);
        drop(entry_lock);

        let object_integrity =
            FreshObjectIntegrity::new(VerifiedObjectIntegrity::new_source(object_identity))
                .with_clone_preserved(clone_preserved);
        let fused_verified_for = if adopted_record_ok {
            adopted_record.verified_for.clone()
        } else {
            Vec::new()
        };
        let object = ExtractedObject {
            path: object_dir,
            source_sri: sri.to_string(),
            object_integrity,
            published_record: adopted_record_ok.then(|| Arc::new(adopted_record)),
            published_record_identity,
            manifest_name: fused_manifest_name,
            manifest_version: fused_manifest_version,
            verified_for: fused_verified_for,
        };
        let link_entry = LinkEntry {
            link_dir: final_dir,
            freshly_populated: true,
            sidecar: Some(sidecar),
            timings: LinkEntryTimings {
                total_ms: renamed.duration_since(total_link_start).as_millis(),
                symlink_ms,
                snapshot_ms,
                sidecar_ms,
                rename_ms,
                build_lock_wait_ns,
                populate_ns: nanos_between(populate_start, renamed),
                adopted_preclone: did_adopt,
                ..LinkEntryTimings::default()
            },
        };
        Ok(FusedExtractResult {
            object,
            link_entry: Some(link_entry),
            source_sri: sri.to_string(),
            stage_timings,
            integrity_ms,
        })
    }

    fn extract_object_with_timings_and_policy(
        &self,
        sri: &str,
        tarball_data: &[u8],
        policy: ObjectIntegrityPolicy,
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        self.extract_object_from_input_with_policy(sri, TarballInput::Bytes(tarball_data), policy)
    }

    fn extract_object_from_input_with_policy(
        &self,
        sri: &str,
        tarball_input: TarballInput<'_>,
        policy: ObjectIntegrityPolicy,
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        let object_dir = self.paths.object_dir(sri)?;
        if let Some(object) = self.reusable_object_for_extraction(&object_dir, sri, policy)? {
            return Ok((object, StageTimings::default()));
        }

        let tmp_dir = self.create_object_staging_dir(&object_dir)?;
        let _cleanup = RemoveStagingOnDrop(tmp_dir.clone());
        let (streamed_integrities, prepared_cas, timings, _) = self.extract_input_into_staging(
            tarball_input,
            &tmp_dir,
            Some((&object_dir, sri)),
            policy,
        )?;
        self.publish_staged_object(
            &tmp_dir,
            object_dir,
            sri,
            policy,
            streamed_integrities,
            prepared_cas,
            timings,
        )
    }

    fn reusable_object_for_extraction(
        &self,
        object_dir: &Path,
        sri: &str,
        policy: ObjectIntegrityPolicy,
    ) -> Result<Option<ExtractedObject>, LpmError> {
        if self.force_reverify {
            return Ok(None);
        }
        let move_read_guard = self
            .object_move_lock(sri)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !object_dir.exists() {
            self.try_migrate_prior_virtual_object(sri, policy)?;
        }
        if !object_dir.exists() {
            return Ok(None);
        }

        let Some(mut object_integrity) =
            object_integrity_or_remove(object_dir, "before re-extract", sri, policy)?
        else {
            return Ok(None);
        };
        let reusable = match self.finish_file_cas_source(
            object_dir,
            sri,
            has_local_source_sentinel(object_dir),
            None,
            policy,
        )? {
            FileCasSourceFinish::Ready {
                integrity: Some(refreshed),
                ..
            } => {
                object_integrity = refreshed;
                true
            }
            FileCasSourceFinish::Ready {
                integrity: None, ..
            } => true,
            FileCasSourceFinish::Unusable => false,
        };
        if !reusable {
            return Ok(None);
        }

        tracing::debug!(target = %object_dir.display(), "virtual store: object hit");
        let (cached_manifest_identity, pending_manifest_identity_backfill) =
            if !super::integrity::object_identity_is_in_tree(object_dir) {
                if let Some(record) = read_object_record(object_dir) {
                    let (mut identity, pending) =
                        super::object_record::resolve_store_record_manifest_identity_read_only(
                            object_dir, record,
                        );
                    if identity.manifest_name.is_none() || identity.manifest_version.is_none() {
                        let (disk_name, disk_version) = read_manifest_identity_from_dir(object_dir);
                        identity.manifest_name = identity.manifest_name.or(disk_name);
                        identity.manifest_version = identity.manifest_version.or(disk_version);
                    }
                    (identity, pending)
                } else {
                    let (manifest_name, manifest_version) =
                        read_manifest_identity_from_dir(object_dir);
                    (
                        super::object_record::WarmManifestIdentity {
                            manifest_name,
                            manifest_version,
                            verified_for: Vec::new(),
                        },
                        None,
                    )
                }
            } else {
                let (manifest_name, manifest_version) = read_manifest_identity_from_dir(object_dir);
                (
                    super::object_record::WarmManifestIdentity {
                        manifest_name,
                        manifest_version,
                        verified_for: Vec::new(),
                    },
                    None,
                )
            };
        drop(move_read_guard);
        if let Some(pending) = pending_manifest_identity_backfill {
            self.try_backfill_manifest_identity_locked(
                sri,
                object_dir,
                &pending.expected_record,
                pending.manifest_name.as_deref(),
                pending.manifest_version.as_deref(),
            );
        }
        self.backfill_security_cache_if_enabled(object_dir, sri);
        Ok(Some(ExtractedObject {
            path: object_dir.to_path_buf(),
            source_sri: sri.to_string(),
            object_integrity: FreshObjectIntegrity::new(object_integrity),
            published_record: None,
            published_record_identity: None,
            manifest_name: cached_manifest_identity.manifest_name,
            manifest_version: cached_manifest_identity.manifest_version,
            verified_for: cached_manifest_identity.verified_for,
        }))
    }

    fn create_object_staging_dir(&self, anchor: &Path) -> Result<PathBuf, LpmError> {
        let tmp_dir = tmp_sibling(anchor);
        self.make_object_staging_dir(anchor, &tmp_dir)?;
        Ok(tmp_dir)
    }

    fn make_object_staging_dir(&self, anchor: &Path, tmp_dir: &Path) -> Result<(), LpmError> {
        if let Some(parent) = anchor.parent() {
            ensure_store_tier_dir_locked_once(parent).map_err(|error| {
                LpmError::Store(format!(
                    "failed to create virtual-store objects dir: {error}"
                ))
            })?;
        }
        match create_tmp_dir_locked(tmp_dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = anchor.parent() {
                    invalidate_hardened_store_tier(parent);
                    ensure_store_tier_dir_locked_once(parent).map_err(|err| {
                        LpmError::Store(format!(
                            "failed to create virtual-store objects dir: {err}"
                        ))
                    })?;
                }
                create_tmp_dir_locked(tmp_dir).map_err(|err| {
                    LpmError::Store(format!(
                        "failed to create virtual-store tmp staging dir: {err}"
                    ))
                })
            }
            Err(error) => Err(LpmError::Store(format!(
                "failed to create virtual-store tmp staging dir: {error}"
            ))),
        }
    }

    fn create_stream_object_staging_dir(&self) -> Result<StreamStagingGuard, LpmError> {
        let objects_root = self.paths.objects_root();
        ensure_store_tier_dir_locked_once(&objects_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store objects dir: {error}"
            ))
        })?;
        let locks_root = self.paths.root().join(STREAM_STAGING_LOCKS_DIR);
        ensure_store_tier_dir_locked_once(&locks_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create streamed-object staging locks dir: {error}"
            ))
        })?;
        let cleanup_lock = locks_root.join(STREAM_STAGING_CLEANUP_LOCK);
        // A staging directory and its lock are made under the cleanup lock,
        // which creators share and a sweep holds alone, so a sweep never finds
        // a directory before its lock is held.
        if !self
            .stream_staging_swept
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            // This store's first streamed object also sweeps what processes
            // that ended without cleaning up left. The scan and the removal
            // run outside the cleanup lock, which only covers setting
            // abandoned directories aside. The lock is taken only if it is
            // free at once: a sweep waiting for creators could wait as long
            // as they keep coming, so a busy lock leaves it for a later one.
            let found = scan_stream_staging(&objects_root, &locks_root);
            if found.dirs.is_empty() && found.stray_locks.is_empty() {
                let staging = {
                    let _cleanup = lpm_common::acquire_single_file_shared_lock(&cleanup_lock)?;
                    self.make_stream_staging(&objects_root, &locks_root)
                };
                remove_stream_staging_trash(&found.trash);
                return staging;
            }
            match lpm_common::open_lock_file_nofollow(&cleanup_lock)
                .map_err(LpmError::Io)
                .and_then(lpm_common::try_acquire_single_file_exclusive_lock_from_file)
            {
                Ok(Some(cleanup)) => {
                    let trash =
                        self.set_aside_abandoned_stream_staging(&objects_root, &locks_root, found);
                    let staging = self.make_stream_staging(&objects_root, &locks_root);
                    drop(cleanup);
                    remove_stream_staging_trash(&trash);
                    return staging;
                }
                Ok(None) => self
                    .stream_staging_swept
                    .store(false, std::sync::atomic::Ordering::Release),
                Err(error) => tracing::debug!(
                    "left abandoned streamed-object staging for a later sweep: {error}"
                ),
            }
        }
        let _cleanup = lpm_common::acquire_single_file_shared_lock(&cleanup_lock)?;
        self.make_stream_staging(&objects_root, &locks_root)
    }

    /// Makes a new staging directory under `objects_root`, lock first. The
    /// caller holds the cleanup lock.
    fn make_stream_staging(
        &self,
        objects_root: &Path,
        locks_root: &Path,
    ) -> Result<StreamStagingGuard, LpmError> {
        let staging_anchor = objects_root.join(STREAM_STAGING_ANCHOR);
        let path = tmp_sibling(&staging_anchor);
        let lock_path = stream_staging_lock_path(locks_root, path.file_name().unwrap_or_default());
        let lock = lpm_common::acquire_single_file_exclusive_lock(&lock_path)?;
        let staging = StreamStagingGuard {
            path,
            lock_path,
            lock: Some(lock),
        };
        self.make_object_staging_dir(&staging_anchor, &staging.path)?;
        #[cfg(test)]
        if let Some(made) = &self.stream_staging_hooks.made {
            made(&staging.path);
        }
        Ok(staging)
    }

    /// Under the exclusive cleanup lock: renames each staging directory in
    /// `found` whose lock nobody holds aside as trash, and removes the staging
    /// locks whose directory is gone and that nobody holds. Returns the trash
    /// to remove once the lock is released, with any an earlier sweep left.
    /// Best effort: an entry it can't handle stays for a later sweep.
    fn set_aside_abandoned_stream_staging(
        &self,
        objects_root: &Path,
        locks_root: &Path,
        found: StreamStagingScan,
    ) -> Vec<PathBuf> {
        let mut trash = found.trash;
        for name in &found.dirs {
            let dir = objects_root.join(name);
            if !std::fs::symlink_metadata(&dir).is_ok_and(|metadata| {
                metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)
            }) {
                continue;
            }
            let lock_path = stream_staging_lock_path(locks_root, name);
            let lock = match lpm_common::open_lock_file_nofollow(&lock_path)
                .map_err(LpmError::Io)
                .and_then(lpm_common::try_acquire_single_file_exclusive_lock_from_file)
            {
                Ok(Some(lock)) => lock,
                Ok(None) => continue,
                Err(error) => {
                    tracing::debug!(
                        "left streamed-object staging {} in place, its lock is unusable: {error}",
                        dir.display()
                    );
                    continue;
                }
            };
            #[cfg(test)]
            if let Some(found) = &self.stream_staging_hooks.found {
                found(&dir);
            }
            let aside = tmp_sibling(&objects_root.join(STREAM_STAGING_TRASH_ANCHOR));
            match std::fs::rename(&dir, &aside) {
                Ok(()) => trash.push(aside),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    // Its lock stays with it, for a later sweep.
                    tracing::debug!(
                        "left streamed-object staging {} in place: {error}",
                        dir.display()
                    );
                    continue;
                }
            }
            drop(lock);
            let _ = std::fs::remove_file(lock_path);
        }
        for name in &found.stray_locks {
            let lock_path = locks_root.join(name);
            let Some(dir_name) = name
                .to_str()
                .and_then(|name| name.strip_suffix(STREAM_STAGING_LOCK_SUFFIX))
            else {
                continue;
            };
            if std::fs::symlink_metadata(objects_root.join(dir_name)).is_ok() {
                continue;
            }
            // Never created here: a lock file its owner removed stays gone.
            let Ok(lock_file) = lpm_common::open_nofollow(&lock_path) else {
                continue;
            };
            if !lock_file.metadata().is_ok_and(|metadata| {
                metadata.is_file() && !lpm_common::is_symlink_or_junction(&metadata)
            }) {
                continue;
            }
            if let Ok(Some(lock)) =
                lpm_common::try_acquire_single_file_exclusive_lock_from_file(lock_file)
            {
                drop(lock);
                let _ = std::fs::remove_file(&lock_path);
            }
        }
        trash
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "extract_staging",
        skip_all
    )]
    fn extract_input_into_staging(
        &self,
        mut tarball_input: TarballInput<'_>,
        tmp_dir: &Path,
        registry_identity: Option<(&Path, &str)>,
        policy: ObjectIntegrityPolicy,
    ) -> Result<
        (
            StagedTreeDigests,
            Option<PreparedSourceRecord>,
            StageTimings,
            Option<String>,
        ),
        LpmError,
    > {
        let mut timings = StageTimings::default();
        let extract_start = std::time::Instant::now();
        let source_analysis_enabled = self.security_analysis_policy.is_enabled();
        let analyzer = std::cell::RefCell::new(lpm_security::behavioral::PackageAnalyzer::new());
        let mut registry_cas_ingest = match (self.file_cas.as_ref(), registry_identity) {
            (Some(cas), Some((object_dir, sri))) => {
                Some(cas.begin_registry_ingest(object_dir, sri)?)
            }
            (Some(_), None) => {
                return Err(LpmError::Store(
                    "streamed object ingest is unavailable for the v3 file CAS".into(),
                ));
            }
            (None, _) => None,
        };
        let inspect_entry = |entry: lpm_extractor::EntryInfo<'_>| {
            if !source_analysis_enabled {
                return;
            }
            analyzer.borrow_mut().note_entry(entry.relative_path);
            if let Some(bytes) = entry.bytes {
                analyzer
                    .borrow_mut()
                    .feed_in_memory_entry(entry.relative_path, bytes);
            } else if lpm_security::behavioral::PackageAnalyzer::needs_deferred_disk_inspection(
                entry.relative_path,
                entry.size,
            ) {
                // Every unbuffered entry that needs disk inspection exceeds the
                // 512 KiB writer buffer and is already written and closed on
                // disk before this callback runs, preserving archive order.
                analyzer.borrow_mut().feed_oversized_source_file(
                    entry.relative_path,
                    &tmp_dir.join(entry.relative_path),
                    entry.size,
                );
            }
        };
        let buffer_predicate = |path: &Path, size: u64| {
            source_analysis_enabled
                && lpm_security::behavioral::PackageAnalyzer::should_buffer_for_in_memory_inspection(
                    path, size,
                )
        };
        #[cfg(target_os = "linux")]
        let use_read_only_hardlink_objects = self.readonly_hardlink_objects
            && self.file_cas.is_none()
            && self.package_import_method.allows_hardlinks();
        #[cfg(windows)]
        let use_read_only_hardlink_objects = self.readonly_hardlink_objects
            && self.file_cas.is_none()
            && self.package_import_method.allows_hardlinks()
            && super::fs_util::windows_copy::dir_is_local_ntfs(tmp_dir);
        #[cfg(not(any(target_os = "linux", windows)))]
        let use_read_only_hardlink_objects = false;
        let use_source_integrity_policy =
            self.file_cas.is_none() && policy == ObjectIntegrityPolicy::Source;
        let compute_entry_digests = true;
        let use_lazy_structural_snapshot = self.file_cas.is_none()
            && policy == ObjectIntegrityPolicy::Source
            && self.readonly_hardlink_objects
            && !self.force_reverify;
        let needs_source_stamp = !use_source_integrity_policy || !use_lazy_structural_snapshot;
        let wall_before_extract_nanos = populate_window_start_nanos();
        let extract_result = lpm_extractor::with_read_only_file_mode(
            use_read_only_hardlink_objects,
            || {
                lpm_extractor::with_source_stamp_collection(needs_source_stamp, || {
                    if !source_analysis_enabled {
                        let pipeline_file = matches!(&tarball_input, TarballInput::File(reader) if file_takes_pipelined_decoder(reader));
                        match &mut tarball_input {
                TarballInput::Bytes(bytes) => {
                    lpm_extractor::extract_tarball_private_staging_with_digest_mode(
                        bytes,
                        tmp_dir,
                        compute_entry_digests,
                    )
                }
                TarballInput::OwnedBytes(bytes) => {
                    let owned = std::mem::take(bytes);
                    lpm_extractor::extract_tarball_owned_private_staging_with_digest_mode(
                        owned,
                        tmp_dir,
                        compute_entry_digests,
                    )
                }
                TarballInput::File(reader) if pipeline_file => {
                    lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_digest_mode(
                        reader,
                        tmp_dir,
                        compute_entry_digests,
                        || {},
                    )
                }
                TarballInput::File(reader) => {
                    lpm_extractor::extract_tarball_from_reader_hybrid_private_staging_with_digest_mode(
                        reader,
                        tmp_dir,
                        compute_entry_digests,
                    )
                }
                TarballInput::LocalFile {
                    reader,
                    use_hybrid_buffered: true,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_hybrid_private_staging_with_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                ),
                TarballInput::LocalFile {
                    reader,
                    use_hybrid_buffered: false,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                    || {},
                ),
                TarballInput::Streaming { reader, .. } => {
                    lpm_extractor::extract_tarball_from_reader_streaming_private_staging_with_digest_mode(
                        &mut **reader,
                        tmp_dir,
                        compute_entry_digests,
                    )
                }
                TarballInput::PipelinedStreaming {
                    reader,
                    cancel_input,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                    cancel_input,
                ),
            }
                    } else {
                        let pipeline_file = matches!(&tarball_input, TarballInput::File(reader) if file_takes_pipelined_decoder(reader));
                        match &mut tarball_input {
                TarballInput::Bytes(bytes) => {
                    lpm_extractor::extract_tarball_private_staging_with_in_memory_inspector_and_digest_mode(
                        bytes,
                        tmp_dir,
                        compute_entry_digests,
                        buffer_predicate,
                        inspect_entry,
                    )
                }
                TarballInput::OwnedBytes(bytes) => {
                    let owned = std::mem::take(bytes);
                    lpm_extractor::extract_tarball_owned_private_staging_with_in_memory_inspector_and_digest_mode(
                        owned,
                        tmp_dir,
                        compute_entry_digests,
                        buffer_predicate,
                        inspect_entry,
                    )
                }
                TarballInput::File(reader) if pipeline_file => {
                    lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector_and_digest_mode(
                        reader,
                        tmp_dir,
                        compute_entry_digests,
                        buffer_predicate,
                        inspect_entry,
                        || {},
                    )
                }
                TarballInput::File(reader) => {
                    lpm_extractor::extract_tarball_from_reader_hybrid_private_staging_with_in_memory_inspector_and_digest_mode(
                        reader,
                        tmp_dir,
                        compute_entry_digests,
                        buffer_predicate,
                        inspect_entry,
                    )
                }
                TarballInput::LocalFile {
                    reader,
                    use_hybrid_buffered: true,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_hybrid_private_staging_with_in_memory_inspector_and_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                    buffer_predicate,
                    inspect_entry,
                ),
                TarballInput::LocalFile {
                    reader,
                    use_hybrid_buffered: false,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector_and_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                    buffer_predicate,
                    inspect_entry,
                    || {},
                ),
                TarballInput::Streaming { reader, .. } => {
                    lpm_extractor::extract_tarball_from_reader_streaming_private_staging_with_in_memory_inspector_and_digest_mode(
                        &mut **reader,
                        tmp_dir,
                        compute_entry_digests,
                        buffer_predicate,
                        inspect_entry,
                    )
                }
                TarballInput::PipelinedStreaming {
                    reader,
                    cancel_input,
                    ..
                } => lpm_extractor::extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector_and_digest_mode(
                    &mut **reader,
                    tmp_dir,
                    compute_entry_digests,
                    buffer_predicate,
                    inspect_entry,
                    cancel_input,
                ),
            }
                    }
                })
            },
        );
        let mut extracted = match extract_result {
            Ok(tree) => tree,
            Err(extract_err) => {
                // Only drain bounded local files to distinguish tampered archives from
                // gzip/tar decode failures. Never drain network/pipelined streams whose
                // `cancel_input` injects `Interrupted` + EOF and would misreport disk-full,
                // size-cap, or unsafe-path errors as `IntegrityMismatch`.
                if let TarballInput::LocalFile {
                    reader,
                    expected_integrity: Some(expected),
                    ..
                } = &mut tarball_input
                    && std::io::copy(&mut **reader, &mut std::io::sink()).is_ok()
                {
                    Self::verify_streamed_integrity(Some(*expected), &**reader)?;
                }
                return Err(extract_err);
            }
        };
        let has_bundled_node_modules = Some(
            extracted.directory_paths.iter().any(|p| {
                p.components().next().is_some_and(|c| {
                    c.as_os_str()
                        .to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("node_modules"))
                })
            }) || extracted.files.iter().any(|f| {
                f.relative_path.components().next().is_some_and(|c| {
                    c.as_os_str()
                        .to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("node_modules"))
                })
            }),
        );

        let computed_sri = match &mut tarball_input {
            TarballInput::LocalFile {
                reader,
                expected_integrity,
                ..
            } => {
                std::io::copy(&mut **reader, &mut std::io::sink()).map_err(LpmError::Io)?;
                let sha512 = reader.canonical_sha512_sri();
                Self::verify_streamed_integrity(*expected_integrity, &**reader)?;
                Some(sha512)
            }
            TarballInput::Streaming {
                reader,
                expected_integrity,
            } => {
                std::io::copy(&mut **reader, &mut std::io::sink()).map_err(LpmError::Io)?;
                let sha512 = reader.canonical_sha512_sri();
                Self::verify_streamed_integrity(*expected_integrity, &**reader)?;
                Some(sha512)
            }
            TarballInput::PipelinedStreaming {
                reader,
                expected_integrity,
                ..
            } => {
                std::io::copy(&mut **reader, &mut std::io::sink()).map_err(LpmError::Io)?;
                let sha512 = reader.canonical_sha512_sri();
                Self::verify_streamed_integrity(*expected_integrity, &**reader)?;
                Some(sha512)
            }
            TarballInput::Bytes(_) | TarballInput::OwnedBytes(_) | TarballInput::File(_) => None,
        };
        strip_object_metadata_names(tmp_dir, &mut extracted)?;
        timings.extract_ms = extract_start.elapsed().as_millis();

        // Ingest deduplicated extracted files into the v3 CAS after streamed
        // integrity verification succeeds and before `StreamedTreeBuilder`
        // records final metadata integrities (hardlinking updates file ctimes).
        if let (Some(cas), Some(ingest)) = (self.file_cas.as_ref(), registry_cas_ingest.as_mut()) {
            for file in &extracted.files {
                cas.ingest_registry_file(
                    ingest,
                    tmp_dir,
                    &file.relative_path,
                    Some(file.size),
                    file.blake3_digest,
                    file.source_stamp,
                )?;
            }
        }

        tracing::event!(name: "finalize_admission_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let finalize_permit_wait_start = std::time::Instant::now();
        let finalize_permit = v2_finalize_limiter().map(|limiter| limiter.acquire());
        timings.finalize_permit_wait_ms = finalize_permit_wait_start.elapsed().as_millis();
        tracing::event!(name: "tree_walk_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let tree_integrity_start = std::time::Instant::now();
        // v3 hardlinks the files into its CAS above, which changes their
        // change times after extraction recorded them, so it walks the tree.
        // Only legacy global-`links/` macOS installs under Source policy consume
        // clone-preserved digests; project-local virtual-store installs
        // (`readonly_hardlink_objects == true`) never populate global `links/`
        // and skip those two extra SHA-256 passes.
        let with_clone_preserved = cfg!(target_os = "macos")
            && policy == ObjectIntegrityPolicy::Source
            && !self.readonly_hardlink_objects;
        let effective_source_sri = registry_identity
            .map(|(_, sri)| sri)
            .or(computed_sri.as_deref());
        let source_content_override = use_source_integrity_policy
            .then(|| effective_source_sri.map(source_object_integrity))
            .flatten();
        let (pkg_json_ino_from_extract, pkg_json_mtime_from_extract): (Option<u64>, Option<i128>) =
            extracted
                .files
                .iter()
                .rfind(|f| f.relative_path == Path::new("package.json"))
                .and_then(|f| f.source_stamp.as_ref())
                .map_or((None, None), |stamp| {
                    #[cfg(unix)]
                    let ino = u64::try_from(stamp.identity.file_id).ok();
                    #[cfg(not(unix))]
                    let ino = None;
                    let mtime = (stamp.mtime_ns > 0).then_some(i128::from(stamp.mtime_ns));
                    (ino, mtime)
                });
        let lazy_structural_digests = if use_lazy_structural_snapshot
            && extracted.directories.is_none()
            && let Some(source_content) = source_content_override.as_ref()
        {
            #[cfg(unix)]
            let touch_ok = touch_dir_now_nofollow(tmp_dir);
            #[cfg(windows)]
            let touch_ok = super::fs_util::windows_copy::dir_is_local_ntfs(tmp_dir);
            #[cfg(not(any(unix, windows)))]
            let touch_ok = false;
            let wall_after_extract_nanos = super::integrity::now_nanos();
            let fs_start = extracted.root_created_at_nanos;
            let fs_end = if touch_ok {
                std::fs::symlink_metadata(tmp_dir).ok().and_then(|meta| {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .and_then(|d| i128::try_from(d.as_nanos()).ok());
                    #[cfg(unix)]
                    let ctime = {
                        use std::os::unix::fs::MetadataExt as _;
                        i128::from(meta.ctime())
                            .checked_mul(1_000_000_000)?
                            .checked_add(i128::from(meta.ctime_nsec()))
                    };
                    #[cfg(not(unix))]
                    let ctime: Option<i128> = None;
                    match (mtime, ctime) {
                        (Some(m), Some(c)) => Some(m.max(c)),
                        (Some(m), None) => Some(m),
                        (None, Some(c)) => Some(c),
                        (None, None) => None,
                    }
                })
            } else {
                None
            };
            let clock_sane = touch_ok
                && fs_start.zip(fs_end).is_some_and(|(start, end)| {
                    #[cfg(unix)]
                    let end_skew_ok = (end - wall_after_extract_nanos).abs() <= 1_000_000_000;
                    #[cfg(not(unix))]
                    let end_skew_ok = end <= wall_after_extract_nanos + 1_000_000_000;
                    end >= start
                        && wall_after_extract_nanos >= wall_before_extract_nanos
                        && (start - wall_before_extract_nanos).abs() <= 1_000_000_000
                        && end_skew_ok
                });
            if clock_sane
                && let (Some(fs_start), Some(fs_end)) = (fs_start, fs_end)
                && let Some((
                    structural_digest,
                    stats,
                    tree_content_digest,
                    non_junk_files,
                    non_junk_bytes,
                )) = super::tree_hash::extracted_tree_structural_digest(
                    &extracted,
                    use_read_only_hardlink_objects,
                )
            {
                let window_start = wall_before_extract_nanos.min(fs_start);
                let window_end = wall_after_extract_nanos.max(fs_end);
                (window_start <= window_end).then_some((
                    TreeIntegrities {
                        content: source_content.clone(),
                        metadata: structural_digest,
                        metadata_no_ctime: String::new(),
                        stats,
                        content_schema: TreeContentSchema::SequentialV1,
                    },
                    (window_start, window_end),
                    tree_content_digest,
                    non_junk_files,
                    non_junk_bytes,
                ))
            } else {
                None
            }
        } else {
            None
        };
        let recorded_integrities = (lazy_structural_digests.is_none()
            && self.file_cas.is_none()
            && (!use_source_integrity_policy || source_content_override.is_some()))
        .then(|| {
            extracted_tree_integrities_with_source_content_and_blake3(
                &extracted,
                with_clone_preserved,
                source_content_override.clone(),
            )
        })
        .flatten();
        let clean_package_root = self.file_cas.is_none() && !source_analysis_enabled;
        let fallback_blake3_summary = (lazy_structural_digests.is_none()
            && recorded_integrities.is_none())
        .then(|| super::tree_hash::extracted_tree_blake3_content_digest(&extracted))
        .flatten();
        let root_package_json = extracted.root_package_json;
        let has_root_binding_gyp = Some(extracted.has_root_binding_gyp);
        let streamed_integrities = match (lazy_structural_digests, recorded_integrities) {
            (
                Some((integrities, window, tree_content_digest, non_junk_files, non_junk_bytes)),
                _,
            ) => Ok(StagedTreeDigests {
                integrities,
                clone_preserved: None,
                structural_window: Some(window),
                readonly_files: use_read_only_hardlink_objects,
                clean_package_root,
                root_package_json,
                has_root_binding_gyp,
                has_bundled_node_modules,
                tree_content_digest,
                expected_file_count: Some(non_junk_files),
                expected_total_bytes: Some(non_junk_bytes),
                package_json_ino: pkg_json_ino_from_extract,
                package_json_mtime_nanos: pkg_json_mtime_from_extract,
            }),
            (None, Some(recorded)) => Ok(StagedTreeDigests {
                integrities: recorded.integrities,
                clone_preserved: recorded.clone_preserved,
                structural_window: None,
                readonly_files: use_read_only_hardlink_objects,
                clean_package_root,
                root_package_json,
                has_root_binding_gyp,
                has_bundled_node_modules,
                tree_content_digest: recorded.tree_content_digest,
                expected_file_count: Some(recorded.non_junk_files),
                expected_total_bytes: Some(recorded.non_junk_bytes),
                package_json_ino: pkg_json_ino_from_extract,
                package_json_mtime_nanos: pkg_json_mtime_from_extract,
            }),
            (None, None) if use_source_integrity_policy => {
                // Fallback (e.g. non-private staging, clock skew, duplicate
                // tar paths, or missing stamps): walk metadata + stats from
                // disk (or full tree integrity if no source SRI is available).
                let (tree_content_digest, expected_file_count, expected_total_bytes) =
                    match fallback_blake3_summary {
                        Some((digest, files, bytes)) => (Some(digest), Some(files), Some(bytes)),
                        None => (None, None, None),
                    };
                if let Some(source_content) = source_content_override {
                    let (fallback_digest, fallback_files, fallback_bytes) = match (
                        tree_content_digest,
                        expected_file_count,
                        expected_total_bytes,
                    ) {
                        (Some(d), Some(f), Some(b)) => (Some(d), Some(f), Some(b)),
                        _ => match super::tree_hash::compute_object_tree_blake3_content_digest(
                            tmp_dir, false, false,
                        ) {
                            Ok((d, f, b)) => (Some(d), Some(f), Some(b)),
                            Err(_) => (None, None, None),
                        },
                    };
                    compute_tree_metadata_integrities_with_stats(tmp_dir).map(|(meta, stats)| {
                        StagedTreeDigests {
                            integrities: TreeIntegrities {
                                content: source_content,
                                metadata: meta.metadata,
                                metadata_no_ctime: meta.metadata_no_ctime,
                                stats,
                                content_schema: TreeContentSchema::SequentialV1,
                            },
                            clone_preserved: None,
                            structural_window: None,
                            readonly_files: use_read_only_hardlink_objects,
                            clean_package_root,
                            root_package_json,
                            has_root_binding_gyp,
                            has_bundled_node_modules,
                            tree_content_digest: fallback_digest,
                            expected_file_count: fallback_files,
                            expected_total_bytes: fallback_bytes,
                            package_json_ino: pkg_json_ino_from_extract,
                            package_json_mtime_nanos: pkg_json_mtime_from_extract,
                        }
                    })
                } else {
                    compute_object_tree_integrities(tmp_dir).map(|integrities| StagedTreeDigests {
                        integrities,
                        clone_preserved: None,
                        structural_window: None,
                        readonly_files: use_read_only_hardlink_objects,
                        clean_package_root,
                        root_package_json,
                        has_root_binding_gyp,
                        has_bundled_node_modules,
                        tree_content_digest,
                        expected_file_count,
                        expected_total_bytes,
                        package_json_ino: pkg_json_ino_from_extract,
                        package_json_mtime_nanos: pkg_json_mtime_from_extract,
                    })
                }
            }
            (None, None) => {
                let (tree_content_digest, expected_file_count, expected_total_bytes) =
                    match fallback_blake3_summary {
                        Some((digest, files, bytes)) => (Some(digest), Some(files), Some(bytes)),
                        None => (None, None, None),
                    };
                StreamedTreeBuilder::from_extraction(extracted.files)
                    .finish(tmp_dir)
                    .map(|integrities| StagedTreeDigests {
                        integrities,
                        clone_preserved: None,
                        structural_window: None,
                        readonly_files: use_read_only_hardlink_objects,
                        clean_package_root,
                        root_package_json,
                        has_root_binding_gyp,
                        has_bundled_node_modules,
                        tree_content_digest,
                        expected_file_count,
                        expected_total_bytes,
                        package_json_ino: pkg_json_ino_from_extract,
                        package_json_mtime_nanos: pkg_json_mtime_from_extract,
                    })
            }
        };
        timings.finalize_tree_integrity_ms = tree_integrity_start.elapsed().as_millis();
        tracing::event!(name: "tree_walk_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = streamed_integrities.is_ok());
        drop(finalize_permit);
        let streamed_integrities = streamed_integrities?;

        if source_analysis_enabled {
            let security_start = std::time::Instant::now();
            let analyzer = analyzer.into_inner();
            timings.source_scan_ns = analyzer.source_scan_ns();
            let analysis = analyzer.finalize(tmp_dir);
            let source_integrity = registry_identity
                .map(|(_, sri)| sri)
                .or(computed_sri.as_deref());
            if let Some(source_integrity) = source_integrity
                && let Err(error) = lpm_security::behavioral::write_cached_analysis(
                    tmp_dir,
                    &analysis,
                    source_integrity,
                )
            {
                tracing::warn!(
                    target = %tmp_dir.display(),
                    "virtual store: failed to write .lpm-security.json: {error}"
                );
            }
            timings.security_ms = security_start.elapsed().as_millis();
        }

        let prepared_cas = match registry_cas_ingest {
            Some(ingest) => self
                .file_cas
                .as_ref()
                .map(|cas| cas.finish_registry_ingest(ingest))
                .transpose()?,
            None => None,
        };
        Ok((streamed_integrities, prepared_cas, timings, computed_sri))
    }

    fn verify_streamed_integrity(
        expected_integrity: Option<&str>,
        reader: &dyn StreamingIntegrityReader,
    ) -> Result<(), LpmError> {
        let Some(expected) = expected_integrity else {
            return Ok(());
        };
        let parsed = lpm_common::Sri::parse(expected)?;
        let matches = reader.sri_matches(&parsed).ok_or_else(|| {
            LpmError::Store(format!(
                "streamed {} verifier was not initialized",
                parsed.strongest_algorithm().as_str()
            ))
        })?;
        if matches {
            Ok(())
        } else {
            let actual = reader
                .integrity_sri(parsed.strongest_algorithm())
                .ok_or_else(|| {
                    LpmError::Store("streamed integrity verifier was not initialized".into())
                })?;
            Err(LpmError::IntegrityMismatch {
                subject: None,
                expected: parsed.canonical_strongest(),
                actual,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "publish_object",
        skip_all
    )]
    fn publish_staged_object(
        &self,
        tmp_dir: &Path,
        object_dir: PathBuf,
        sri: &str,
        policy: ObjectIntegrityPolicy,
        staged: StagedTreeDigests,
        prepared_cas: Option<PreparedSourceRecord>,
        mut timings: StageTimings,
    ) -> Result<(ExtractedObject, StageTimings), LpmError> {
        let early_finalize_ms = timings.finalize_tree_integrity_ms;
        let finalize_start = std::time::Instant::now();
        let move_read_guard = (!self.force_reverify).then(|| {
            self.object_move_lock(sri)
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let move_write_guard = self.force_reverify.then(|| {
            self.object_move_lock(sri)
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        tracing::event!(name: "sidecars_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let object_integrity_start = std::time::Instant::now();
        let StagedTreeDigests {
            integrities: streamed_integrities,
            clone_preserved,
            structural_window,
            readonly_files,
            clean_package_root,
            root_package_json,
            has_root_binding_gyp,
            has_bundled_node_modules,
            tree_content_digest,
            expected_file_count,
            expected_total_bytes,
            package_json_ino: staged_pkg_json_ino,
            package_json_mtime_nanos: staged_pkg_json_mtime_nanos,
        } = staged;
        let no_in_tree_markers = clean_package_root;
        #[cfg(target_os = "macos")]
        let clean_package_root = if clean_package_root {
            // `objects/` is already `0o700` with inherited ACLs dropped, so setting
            // the published package dir itself to `0o755` once before rename lets
            // every subsequent APFS `clonefile(2)` inherit `0o755` in a single syscall.
            // Only record `clean_package_root = true` if `chmod` actually succeeded.
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(tmp_dir, std::fs::Permissions::from_mode(0o755)).is_ok()
        } else {
            false
        };
        #[cfg(not(target_os = "macos"))]
        let clean_package_root = {
            // Non-macOS staging roots retain `0o700` on Linux (or default ACLs
            // on Windows); persist `false` so restoring a Linux store on macOS
            // never skips the `0o755` chmod after APFS `clonefile`.
            let _ = clean_package_root;
            false
        };
        // Extract `manifest_name` and `manifest_version` (and optional peer / bin
        // hints for v2 records) before branching on v2 vs v3 file-CAS.
        let pkg_json_bytes_once = match root_package_json {
            Some(bytes) => Ok(bytes),
            None => lpm_common::read_file_capped(&tmp_dir.join("package.json"), 1024 * 1024)
                .map_err(|_| ()),
        };
        let no_optional_peers_fast = pkg_json_bytes_once.as_ref().is_ok_and(|bytes| {
            const PEER_META_KEY: &[u8] = b"peerDependenciesMeta";
            const UNICODE_ESCAPE: &[u8] = b"\\u";
            !bytes
                .windows(PEER_META_KEY.len())
                .any(|w| w == PEER_META_KEY)
                && !bytes
                    .windows(UNICODE_ESCAPE.len())
                    .any(|w| w == UNICODE_ESCAPE)
        });
        let ParsedRootManifestHints {
            name: extracted_manifest_name,
            version: extracted_manifest_version,
            optional_peer_names: extracted_optional_peer_names,
            has_bin: extracted_has_bin,
        } = pkg_json_bytes_once.as_ref().ok().map_or(
            ParsedRootManifestHints {
                name: None,
                version: None,
                optional_peer_names: None,
                has_bin: None,
            },
            |bytes| parse_root_manifest_hints_from_bytes(bytes, no_optional_peers_fast),
        );
        // The default store keeps an object's identity in one record beside
        // its tree. v3 keeps it in the tree, where its CAS source reads it.
        let (integrities, record) = if self.file_cas.is_none() {
            let object_identity = match policy {
                ObjectIntegrityPolicy::Tree => streamed_integrities.content.clone(),
                ObjectIntegrityPolicy::Source => source_object_integrity(sri),
            };
            let (no_optional_peers, no_lifecycle_scripts) = {
                match pkg_json_bytes_once {
                    Ok(bytes) => {
                        let no_opt = no_optional_peers_fast;
                        let has_binding_gyp = match has_root_binding_gyp {
                            Some(true) => true,
                            #[cfg(target_os = "linux")]
                            Some(false) => false,
                            // On Windows and macOS (case-folding / trailing-dot
                            // / HFS+ ignorable-char aliasing), treat `false`
                            // as uncertain and let the OS `symlink_metadata`
                            // probe confirm absence as defense-in-depth.
                            #[cfg(not(target_os = "linux"))]
                            Some(false) => match tmp_dir.join("binding.gyp").symlink_metadata() {
                                Ok(_) => true,
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                                Err(_) => true,
                            },
                            None => match tmp_dir.join("binding.gyp").symlink_metadata() {
                                Ok(_) => true,
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                                Err(_) => true,
                            },
                        };
                        let no_scripts = std::str::from_utf8(&bytes).ok().is_some_and(|text| {
                            lpm_security::script_hash::manifest_text_is_scriptless(
                                text,
                                has_binding_gyp,
                            )
                            .unwrap_or(false)
                        });
                        (no_opt, no_scripts)
                    }
                    Err(()) => (false, false),
                }
            };
            let tree_snapshot = if let Some((window_start, window_end)) = structural_window {
                super::integrity::TreeSnapshot::for_structural_window(
                    &object_identity,
                    &streamed_integrities.metadata,
                    window_start,
                    window_end,
                )
            } else {
                super::integrity::TreeSnapshot::of_object_tree(&streamed_integrities)
                    .with_clone_preserved(clone_preserved.clone())
            };
            let (object_dir_mtime_nanos, object_dir_ino, object_dir_nlink) =
                std::fs::symlink_metadata(tmp_dir)
                    .ok()
                    .map_or((None, None, None), |meta| {
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .and_then(|d| i128::try_from(d.as_nanos()).ok());
                        #[cfg(unix)]
                        let (ino, nlink) = {
                            use std::os::unix::fs::MetadataExt as _;
                            (Some(meta.ino()), Some(meta.nlink()))
                        };
                        #[cfg(not(unix))]
                        let (ino, nlink) = (None, None);
                        (mtime, ino, nlink)
                    });
            let (package_json_ino, package_json_mtime_nanos) =
                if staged_pkg_json_ino.is_some() || staged_pkg_json_mtime_nanos.is_some() {
                    (staged_pkg_json_ino, staged_pkg_json_mtime_nanos)
                } else {
                    std::fs::symlink_metadata(tmp_dir.join("package.json"))
                        .ok()
                        .map_or((None, None), |meta| {
                            #[cfg(unix)]
                            let ino = {
                                use std::os::unix::fs::MetadataExt as _;
                                Some(meta.ino())
                            };
                            #[cfg(not(unix))]
                            let ino = None;
                            let mtime = meta
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .and_then(|d| i128::try_from(d.as_nanos()).ok());
                            (ino, mtime)
                        })
                };
            let mut record = ObjectRecord::new(sri, object_identity.clone(), tree_snapshot)
                .with_materialization_flags(readonly_files, clean_package_root, no_optional_peers)
                .with_no_in_tree_markers(no_in_tree_markers)
                .with_optional_peer_names(extracted_optional_peer_names)
                .with_has_bin(extracted_has_bin)
                .with_no_lifecycle_scripts(no_lifecycle_scripts)
                .with_has_bundled_node_modules(has_bundled_node_modules)
                .with_manifest_name(extracted_manifest_name.clone())
                .with_manifest_version(extracted_manifest_version.clone())
                .with_content_expectations(
                    tree_content_digest,
                    expected_file_count,
                    expected_total_bytes,
                    object_dir_mtime_nanos,
                    None,
                    object_dir_ino,
                    object_dir_nlink,
                    package_json_ino,
                    package_json_mtime_nanos,
                );
            if let Some(coord) = self.verified_coordinate.as_deref() {
                record.add_verified_for(&coord.0, &coord.1);
            }
            let prepared_record = if self.force_reverify {
                None
            } else {
                Some(write_object_record_before_publish(&object_dir, &record)?)
            };
            let integrities = TreeIntegrities {
                content: object_identity,
                ..streamed_integrities
            };
            (integrities, Some((record, prepared_record)))
        } else {
            let integrities = write_object_integrity_for_policy_with_tree_unpublished(
                tmp_dir,
                sri,
                policy,
                streamed_integrities,
            )?;
            (integrities, None)
        };
        timings.finalize_tree_integrity_ms = timings
            .finalize_tree_integrity_ms
            .saturating_add(object_integrity_start.elapsed().as_millis());
        tracing::event!(name: "sidecars_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let stats = integrities.stats;
        timings.file_count = stats.file_count;
        timings.dir_count = stats.dir_count;
        timings.symlink_count = stats.symlink_count;
        timings.unpacked_bytes = stats.unpacked_bytes;
        let object_integrity =
            FreshObjectIntegrity::new(VerifiedObjectIntegrity::new(integrities.content))
                .with_clone_preserved(clone_preserved);

        if record.is_none() {
            tracing::event!(name: "sri_write_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let integrity_write_start = std::time::Instant::now();
            std::fs::write(tmp_dir.join(".integrity"), sri).map_err(|error| {
                LpmError::Store(format!("failed to write virtual-store .integrity: {error}"))
            })?;
            timings.finalize_integrity_write_ms = integrity_write_start.elapsed().as_millis();
            tracing::event!(name: "sri_write_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        }

        #[cfg(test)]
        if let Some((arrived, resume)) = &self.object_publish_barriers {
            arrived.wait();
            resume.wait();
        }
        // Hold the shared per-SRI adopt lock across publish rename + record
        // settlement when a pre-existing record was already present (rare
        // collision path). When `write_object_record_before_publish`
        // exclusively created `<sri>.json`, settlement checks `(dev, ino)`
        // via a single `lstat` and only takes the adopt lock on the rare
        // fallback path where the record disappeared or changed inode.
        let needs_eager_adopt_lock = record
            .as_ref()
            .and_then(|(_, prepared)| prepared.as_ref())
            .is_some_and(|prepared| !prepared.has_exclusive_identity());
        let force_adopt_write_lock = if self.force_reverify {
            Some(self.acquire_object_adopt_write_lock(sri)?)
        } else {
            None
        };
        let mut publish_adopt_read_lock = if force_adopt_write_lock.is_some() {
            None
        } else if needs_eager_adopt_lock {
            self.acquire_object_adopt_read_lock_or_readonly(sri)
                .ok()
                .flatten()
        } else if record.is_some() {
            // Peterson-style barrier against concurrent adopters: zero file
            // creation / zero flock on uncontended cold installs (ENOENT),
            // while strictly blocking our rename if an adopter already holds
            // `adopt-<sri>.lock`.
            self.wait_for_existing_object_adopt_lock(sri).ok().flatten()
        } else {
            None
        };
        if publish_adopt_read_lock.is_some()
            && let Some((record, Some(prepared_record))) = &record
            && !prepared_record.exclusively_created_record_intact()
            && !super::object_record::has_object_record(&object_dir)
        {
            write_object_record_before_publish(&object_dir, record)?;
        }
        tracing::event!(name: "rename_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let rename_start = std::time::Instant::now();
        struct ForceObjectBackupGuard {
            object_dir: PathBuf,
            backup: Option<PathBuf>,
            swapped_new_in_place: bool,
        }
        impl ForceObjectBackupGuard {
            fn commit(mut self) {
                if let Some(backup) = self.backup.take() {
                    let _ = lpm_common::remove_path_entry(&backup);
                }
            }
        }
        impl Drop for ForceObjectBackupGuard {
            fn drop(&mut self) {
                let Some(backup) = self.backup.take() else {
                    return;
                };
                if self.object_dir.symlink_metadata().is_err() {
                    let _ = rename_entry_with_retry(&backup, &self.object_dir, &[5, 15, 50, 150]);
                    return;
                }
                if !self.swapped_new_in_place {
                    let _ = lpm_common::remove_path_entry(&backup);
                    return;
                }
                // Post-swap record settlement or CAS registration failed after
                // `tmp_dir` replaced `object_dir`; move the incomplete replacement
                // aside and restore the original usable backup before returning Err.
                let failed_new = tmp_sibling(&self.object_dir);
                if rename_entry_with_retry(&self.object_dir, &failed_new, &[5, 15, 50, 150]).is_ok()
                {
                    if rename_entry_with_retry(&backup, &self.object_dir, &[5, 15, 50, 150]).is_ok()
                    {
                        let _ = lpm_common::remove_path_entry(&failed_new);
                    } else {
                        let _ = rename_entry_with_retry(
                            &failed_new,
                            &self.object_dir,
                            &[5, 15, 50, 150],
                        );
                    }
                }
            }
        }
        let mut force_backup_guard = ForceObjectBackupGuard {
            object_dir: object_dir.clone(),
            backup: None,
            swapped_new_in_place: false,
        };
        if self.force_reverify && object_dir.symlink_metadata().is_ok() {
            let backup = tmp_sibling(&object_dir);
            rename_entry_with_retry(&object_dir, &backup, &[5, 15, 50, 150]).map_err(|error| {
                LpmError::Store(format!(
                    "failed to move existing virtual-store object aside for --force replacement at {}: {error}",
                    object_dir.display()
                ))
            })?;
            force_backup_guard.backup = Some(backup);
        }
        // Capture the exclusively owned `tmp_dir`'s directory identity BEFORE
        // the unlocked rename (same-parent rename preserves `(dev, ino)` on
        // Unix and `FileIdentity` on Windows) so a concurrent `--force` swap
        // right after rename can never be bound into `published_record_identity`.
        let staged_dir_identity = record
            .is_some()
            .then(|| super::object_record::CapturedObjectDirIdentity::capture(tmp_dir))
            .flatten();
        let mut rename_result = rename_entry_with_retry(tmp_dir, &object_dir, &[5, 15, 50, 150]);
        // If an unlocked publish lost the rename race, synchronize on the
        // shared adopt lock and retry once before collision recovery so a
        // concurrent adopter cannot move `objects/<sri>` mid-recovery.
        if rename_result.is_err()
            && !self.force_reverify
            && record.is_some()
            && publish_adopt_read_lock.is_none()
        {
            publish_adopt_read_lock = self
                .acquire_object_adopt_read_lock_or_readonly(sri)
                .ok()
                .flatten();
            rename_result = rename_entry_with_retry(tmp_dir, &object_dir, &[5, 15, 50, 150]);
        }
        timings.finalize_rename_ms = rename_start.elapsed().as_millis();
        tracing::event!(name: "rename_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = rename_result.is_ok());
        let result = match rename_result {
            Ok(()) => {
                force_backup_guard.swapped_new_in_place = true;
                let mut published_record_identity = None;
                let mut adopted_during_settlement = false;
                let mut record = record;
                if let Some((record, prepared_record)) = &mut record {
                    match prepared_record {
                        None => {
                            // `force_reverify` writes the record after rename,
                            // so capture post-rename `object_dir` ctime as well.
                            #[cfg(unix)]
                            if let Ok(meta) = std::fs::symlink_metadata(&object_dir) {
                                use std::os::unix::fs::MetadataExt as _;
                                record.object_dir_ctime_nanos = i128::from(meta.ctime())
                                    .checked_mul(1_000_000_000)
                                    .and_then(|s| s.checked_add(i128::from(meta.ctime_nsec())));
                            }
                            published_record_identity =
                                replace_object_record_with_identity(&object_dir, record)?
                                    .and_then(|id| id.with_captured_dir(staged_dir_identity));
                        }
                        Some(prepared_record) if prepared_record.has_exclusive_identity() => {
                            if prepared_record.exclusively_created_record_intact() {
                                published_record_identity = prepared_record
                                    .created_identity()
                                    .and_then(|id| id.with_captured_dir(staged_dir_identity));
                            } else {
                                if publish_adopt_read_lock.is_none()
                                    && force_adopt_write_lock.is_none()
                                {
                                    publish_adopt_read_lock = self
                                        .acquire_object_adopt_read_lock_or_readonly(sri)
                                        .ok()
                                        .flatten();
                                }
                                if super::integrity::is_real_directory(&object_dir) {
                                    settle_object_record_after_publish_prepared(
                                        &object_dir,
                                        record,
                                        prepared_record,
                                    )?;
                                } else if !read_object_record(&object_dir).is_some_and(|kept| {
                                    kept.source_sri == sri
                                        && resolve_adopted_link_pkg_dir(self.paths.root(), &kept)
                                            .is_some()
                                }) {
                                    return Err(LpmError::Store(format!(
                                        "virtual-store object directory disappeared during publish settlement at {}",
                                        object_dir.display()
                                    )));
                                } else {
                                    adopted_during_settlement = true;
                                }
                            }
                        }
                        Some(prepared_record) => {
                            settle_object_record_after_publish_prepared(
                                &object_dir,
                                record,
                                prepared_record,
                            )?;
                        }
                    }
                    if !adopted_during_settlement {
                        self.record_object_meta_index_dirty(&object_dir);
                    }
                }
                let cas_verified_persisted = match self.finish_file_cas_source_with_timings(
                    &object_dir,
                    sri,
                    false,
                    policy,
                    FileCasFinishContext {
                        prepared: prepared_cas.as_ref(),
                        reuse_timings: None,
                        validation_batch: None,
                        holds_adopt_write_lock: force_adopt_write_lock.is_some(),
                    },
                )? {
                    FileCasSourceFinish::Ready {
                        verified_coordinate_persisted,
                        ..
                    } => verified_coordinate_persisted,
                    FileCasSourceFinish::Unusable => {
                        return Err(LpmError::Store(format!(
                            "freshly extracted v3 CAS source became unusable at {}",
                            object_dir.display()
                        )));
                    }
                };
                force_backup_guard.commit();
                self.note_force_verified_sri(sri);
                #[cfg(unix)]
                {
                    if let Some(preclones) = self.link_preclones() {
                        preclones.schedule(&object_dir);
                    }
                    if !self
                        .link_staging_swept
                        .load(std::sync::atomic::Ordering::Acquire)
                        && !self
                            .link_staging_swept
                            .swap(true, std::sync::atomic::Ordering::AcqRel)
                    {
                        super::link_preclone::sweep_abandoned_in_background(self.paths.root());
                    }
                }
                let published_manifest_name = record
                    .as_ref()
                    .and_then(|(record, _)| record.manifest_name.clone())
                    .or(extracted_manifest_name);
                let published_manifest_version = record
                    .as_ref()
                    .and_then(|(record, _)| record.manifest_version.clone())
                    .or(extracted_manifest_version);
                let published_verified_for = if let Some((ref record, _)) = record {
                    record.verified_for.clone()
                } else if cas_verified_persisted
                    && let Some(coord) = self.verified_coordinate.as_deref()
                    && let Some(entry) =
                        super::object_record::format_verified_for_entry(&coord.0, &coord.1)
                {
                    vec![entry]
                } else {
                    Vec::new()
                };
                Ok(ExtractedObject {
                    path: object_dir,
                    source_sri: sri.to_string(),
                    object_integrity,
                    published_record: (!adopted_during_settlement)
                        .then(|| record.map(|(record, _)| Arc::new(record)))
                        .flatten(),
                    published_record_identity,
                    manifest_name: published_manifest_name,
                    manifest_version: published_manifest_version,
                    verified_for: published_verified_for,
                })
            }
            Err(error) if self.force_reverify => {
                drop(force_backup_guard);
                let _ = std::fs::remove_dir_all(tmp_dir);
                Err(LpmError::Store(format!(
                    "failed to replace virtual-store object for --force at {}: {error}",
                    object_dir.display()
                )))
            }
            Err(error) => {
                tracing::event!(name: "collision_recovery_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                let collision_start = std::time::Instant::now();
                let object_dir = finish_object_rename_after_collision(
                    tmp_dir,
                    &object_dir,
                    sri,
                    "virtual-store extract",
                    error,
                    policy,
                    record.as_ref().map(|(record, _)| record),
                )?;
                timings.finalize_collision_recovery_ms = collision_start.elapsed().as_millis();
                tracing::event!(name: "collision_recovery_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                let mut object_integrity = object_integrity_or_remove(
                    &object_dir,
                    "after virtual-store extract collision",
                    sri,
                    policy,
                )?
                .ok_or_else(|| {
                    LpmError::Store(format!(
                        "virtual-store extract collision left no reusable object at {}",
                        object_dir.display()
                    ))
                })?;
                match self.finish_file_cas_source(&object_dir, sri, false, None, policy)? {
                    FileCasSourceFinish::Ready {
                        integrity: Some(refreshed),
                        ..
                    } => {
                        object_integrity = refreshed;
                    }
                    FileCasSourceFinish::Ready {
                        integrity: None, ..
                    } => {}
                    FileCasSourceFinish::Unusable => {
                        return Err(LpmError::Store(format!(
                            "v3 CAS extract collision left no reusable object at {}",
                            object_dir.display()
                        )));
                    }
                }
                drop(publish_adopt_read_lock.take());
                drop(force_adopt_write_lock);
                drop(move_read_guard);
                drop(move_write_guard);
                self.backfill_security_cache_if_enabled(&object_dir, sri);
                let collision_manifest_name = record
                    .as_ref()
                    .and_then(|(record, _)| record.manifest_name.clone())
                    .or(extracted_manifest_name);
                let collision_manifest_version = record
                    .as_ref()
                    .and_then(|(record, _)| record.manifest_version.clone())
                    .or(extracted_manifest_version);
                Ok(ExtractedObject {
                    path: object_dir,
                    source_sri: sri.to_string(),
                    object_integrity: FreshObjectIntegrity::new(object_integrity),
                    published_record: None,
                    published_record_identity: None,
                    manifest_name: collision_manifest_name,
                    manifest_version: collision_manifest_version,
                    verified_for: Vec::new(),
                })
            }
        };
        drop(publish_adopt_read_lock);
        timings.finalize_ms =
            early_finalize_ms.saturating_add(finalize_start.elapsed().as_millis());
        result.map(|object| (object, timings))
    }

    /// Stream an archive with gzip decoding ahead of file extraction.
    ///
    /// Input cancellation must unblock a pending read if extraction fails. When
    /// source inspection is enabled, extraction retains the sequential callback path.
    pub fn extract_object_from_pipelined_stream(
        &self,
        reader: impl std::io::Read + Send,
        expected_integrity: Option<&str>,
        max_compressed_size: u64,
        cancel_input: impl Fn(),
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        let staging = self.prepare_streaming_staging()?;
        let size_limited = SizeLimitedReader::new(reader, max_compressed_size);
        let mut hashing_reader =
            HashingReader::for_expected_integrity(size_limited, expected_integrity)?;
        self.extract_streaming_input(
            staging,
            TarballInput::PipelinedStreaming {
                reader: &mut hashing_reader,
                expected_integrity,
                cancel_input: &cancel_input,
            },
        )
    }

    /// Stream an exclusively owned tarball whose SHA-512 was computed during download.
    /// The caller must ensure the reader contains exactly those unchanged bytes.
    /// Declared integrity, compressed size, and archive contents are still validated.
    pub fn extract_object_from_stream_with_known_sha512(
        &self,
        reader: impl std::io::Read,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
        max_compressed_size: u64,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        self.extract_object_from_stream_with_identity(
            reader,
            Some(canonical_sri),
            expected_integrity,
            max_compressed_size,
        )
    }

    /// Extract an exclusively owned, fully downloaded regular file from its beginning.
    /// The caller must preserve the bytes whose SHA-512 was computed during download.
    /// Declared integrity, compressed size, and archive contents are still validated.
    pub fn extract_object_from_file_with_known_sha512(
        &self,
        mut file: std::fs::File,
        canonical_sri: &str,
        expected_integrity: Option<&str>,
        max_compressed_size: u64,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        use std::io::Seek;
        if !file.metadata()?.is_file() {
            return Err(LpmError::Store(
                "tarball input must be a regular file".into(),
            ));
        }
        file.rewind()?;
        let staging = self.prepare_streaming_staging()?;
        let size_limited = SizeLimitedReader::new(tarball_file_reader(file), max_compressed_size);
        let mut reader =
            HashingReader::with_known_sha512(size_limited, canonical_sri, expected_integrity)?;
        self.extract_streaming_input(
            staging,
            TarballInput::PipelinedStreaming {
                reader: &mut reader,
                expected_integrity,
                cancel_input: &|| {},
            },
        )
    }

    fn extract_object_from_stream_with_identity(
        &self,
        reader: impl std::io::Read,
        canonical_sri: Option<&str>,
        expected_integrity: Option<&str>,
        max_compressed_size: u64,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        let staging = self.prepare_streaming_staging()?;
        let size_limited = SizeLimitedReader::new(reader, max_compressed_size);
        let mut hashing_reader = match canonical_sri {
            Some(sri) => HashingReader::with_known_sha512(size_limited, sri, expected_integrity)?,
            None => HashingReader::for_expected_integrity(size_limited, expected_integrity)?,
        };
        self.extract_streaming_input(
            staging,
            TarballInput::Streaming {
                reader: &mut hashing_reader,
                expected_integrity,
            },
        )
    }

    fn prepare_streaming_staging(&self) -> Result<StreamStagingGuard, LpmError> {
        if !self.supports_streamed_object_ingest() {
            return Err(LpmError::Store(
                "streamed object ingest is unavailable for the v3 file CAS".into(),
            ));
        }
        self.create_stream_object_staging_dir()
    }

    fn extract_streaming_input(
        &self,
        staging: StreamStagingGuard,
        input: TarballInput<'_>,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        let tmp_dir = &staging.path;
        let (streamed_integrities, prepared_cas, timings, computed_sri) =
            self.extract_input_into_staging(input, tmp_dir, None, self.object_integrity_policy)?;
        let computed_sri = computed_sri.ok_or_else(|| {
            LpmError::Store("streamed object ingest did not compute a canonical SRI".into())
        })?;
        let object_dir = self.paths.object_dir(&computed_sri)?;
        if let Some(object) = self.reusable_object_for_extraction(
            &object_dir,
            &computed_sri,
            self.object_integrity_policy,
        )? {
            return Ok((object, computed_sri, timings));
        }
        let (object, timings) = self.publish_staged_object(
            tmp_dir,
            object_dir,
            &computed_sri,
            self.object_integrity_policy,
            streamed_integrities,
            prepared_cas,
            timings,
        )?;
        Ok((object, computed_sri, timings))
    }

    /// Extract from a buffered byte slice when the SRI isn't known
    /// upfront. Hashes the bytes (SHA-512), verifies against
    /// `expected_integrity` if provided, then delegates to
    /// [`Self::extract_object_with_timings`].
    ///
    /// This remains the byte-slice entry point for callers that already own
    /// an archive buffer. Install downloads use the file-backed sibling so
    /// compressed bodies do not accumulate on the heap.
    ///
    /// `expected_integrity` is the registry-supplied SRI. If `Some`
    /// and uses SHA-1, SHA-256, or SHA-512, mismatch returns
    /// [`LpmError::IntegrityMismatch`].
    pub fn extract_object_from_bytes(
        &self,
        tarball_data: &[u8],
        expected_integrity: Option<&str>,
    ) -> Result<(PathBuf, String, StageTimings), LpmError> {
        self.extract_object_from_bytes_with_fresh_integrity(tarball_data, expected_integrity)
            .map(|(object, sri, timings)| (object.path, sri, timings))
    }

    /// Same as [`Self::extract_object_from_bytes`], but returns the
    /// fresh object handle for same-task link-entry population.
    pub fn extract_object_from_bytes_with_fresh_integrity(
        &self,
        tarball_data: &[u8],
        expected_integrity: Option<&str>,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        self.extract_object_from_bytes_with_policy(
            tarball_data,
            expected_integrity,
            self.object_integrity_policy,
        )
    }

    fn extract_object_from_bytes_with_policy(
        &self,
        tarball_data: &[u8],
        expected_integrity: Option<&str>,
        policy: ObjectIntegrityPolicy,
    ) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
        let computed_sri = crate::compute_sri_hash(tarball_data);

        // Verify against the algorithm declared in `expected`.
        // The v2 path mirrors v1: sha512 stays the canonical algorithm
        // (`computed_sri`), sha256 is computed on-demand from the
        // already-buffered tarball bytes when the lockfile declares it.
        // Pre-fix the non-sha512 path silently trusted the computed
        // sha512 — letting a coerced lockfile pass without any check.
        if let Some(expected) = expected_integrity {
            let parsed = lpm_common::Sri::parse(expected)?;
            if parsed.strongest_algorithm() == HashAlgorithm::Sha512 {
                let computed = Integrity::parse(&computed_sri)?;
                parsed.verify_integrity(&computed)?;
            } else {
                parsed.verify(tarball_data)?;
            }
        }

        let (object, timings) =
            self.extract_object_with_timings_and_policy(&computed_sri, tarball_data, policy)?;
        Ok((object, computed_sri, timings))
    }

    /// Populate `links/<graph-key>/` with the package bytes, sibling
    /// symlinks, and sidecar metadata. Idempotent: if the entry is
    /// already complete and its package tree still matches the source
    /// object identity, refreshes [`LinkMeta::last_referenced_at`] and
    /// short-circuits.
    ///
    /// Atomicity contract:
    /// - Final visible state is created via
    ///   `links/<graph-key>.tmp.<pid>.<tid>/` → atomic rename.
    /// - The sidecar is written INSIDE the tmp dir before the rename,
    ///   so the published entry already has its `.lpm-link-meta.json`
    ///   on first visibility — no observer can see a half-populated
    ///   entry with missing metadata.
    /// - On any error mid-way, the tmp dir is cleaned up before
    ///   returning.
    pub fn populate_link_entry(&self, request: LinkEntryRequest) -> Result<LinkEntry, LpmError> {
        self.populate_link_entry_with_stage_hook(
            request,
            None,
            None,
            None,
            self.object_integrity_policy,
            None,
            false,
        )
    }

    /// Populate a link entry, running `post_stage(staging_package_dir, pristine_object_dir)`
    /// inside the private staging directory before the atomic rename into the
    /// shared store. If `post_stage` returns `Ok(true)`, a layout-content tree
    /// snapshot is recorded in staging before publish; if `post_stage` returns
    /// an error, the staging directory is deleted and any existing shared entry
    /// is left untouched.
    pub fn populate_link_entry_with_post_stage<F>(
        &self,
        request: LinkEntryRequest,
        mut post_stage: F,
    ) -> Result<LinkEntry, LpmError>
    where
        F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
    {
        self.populate_link_entry_with_stage_hook(
            request,
            None,
            None,
            None,
            self.object_integrity_policy,
            Some(&mut post_stage),
            false,
        )
    }

    /// Populate a link entry using a previously verified object digest.
    pub fn populate_link_entry_with_verified_object(
        &self,
        request: LinkEntryRequest,
        verified_object_integrity: &VerifiedObjectIntegrity,
    ) -> Result<LinkEntry, LpmError> {
        self.populate_link_entry_with_stage_hook(
            request,
            Some(verified_object_integrity),
            None,
            None,
            self.object_integrity_policy,
            None,
            false,
        )
    }

    /// Populate a link entry using a previously verified object digest and a
    /// private post-stage transform hook (see [`Self::populate_link_entry_with_post_stage`]).
    pub fn populate_link_entry_with_verified_object_and_post_stage<F>(
        &self,
        request: LinkEntryRequest,
        verified_object_integrity: &VerifiedObjectIntegrity,
        mut post_stage: F,
    ) -> Result<LinkEntry, LpmError>
    where
        F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
    {
        self.populate_link_entry_with_stage_hook(
            request,
            Some(verified_object_integrity),
            None,
            None,
            self.object_integrity_policy,
            Some(&mut post_stage),
            false,
        )
    }

    /// Force an atomic re-stage of an existing link entry through `post_stage`
    /// inside a private staging directory before swapping it into place.
    pub fn repopulate_link_entry_with_post_stage<F>(
        &self,
        request: LinkEntryRequest,
        mut post_stage: F,
    ) -> Result<LinkEntry, LpmError>
    where
        F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
    {
        self.populate_link_entry_with_stage_hook(
            request,
            None,
            None,
            None,
            self.object_integrity_policy,
            Some(&mut post_stage),
            true,
        )
    }

    /// Populate a link entry immediately after this install extracted
    /// the object and computed its object digest.
    pub fn populate_link_entry_with_fresh_object(
        &self,
        request: LinkEntryRequest,
        fresh_object: &ExtractedObject,
    ) -> Result<LinkEntry, LpmError> {
        self.populate_link_entry_with_fresh_object_inner(request, fresh_object, None)
    }

    /// Populate a link entry from a freshly extracted object with a private
    /// post-stage transform hook (see [`Self::populate_link_entry_with_post_stage`]).
    pub fn populate_link_entry_with_fresh_object_and_post_stage<F>(
        &self,
        request: LinkEntryRequest,
        fresh_object: &ExtractedObject,
        mut post_stage: F,
    ) -> Result<LinkEntry, LpmError>
    where
        F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
    {
        self.populate_link_entry_with_fresh_object_inner(
            request,
            fresh_object,
            Some(&mut post_stage),
        )
    }

    fn populate_link_entry_with_fresh_object_inner(
        &self,
        request: LinkEntryRequest,
        fresh_object: &ExtractedObject,
        post_stage: Option<PostStageHook<'_>>,
    ) -> Result<LinkEntry, LpmError> {
        if fresh_object.source_sri != request.source_sri {
            return Err(LpmError::Store(format!(
                "fresh virtual-store link extracted object SRI mismatch: fresh {}, request {}",
                fresh_object.source_sri, request.source_sri
            )));
        }
        let expected_object_dir = self.paths.object_dir(&request.source_sri)?;
        if request.object_dir != expected_object_dir {
            return Err(LpmError::Store(format!(
                "fresh virtual-store link request object path mismatch for {}: request {}, expected {}",
                request.source_sri,
                request.object_dir.display(),
                expected_object_dir.display()
            )));
        }
        if fresh_object.path != expected_object_dir {
            return Err(LpmError::Store(format!(
                "fresh virtual-store link extracted object path mismatch for {}: fresh {}, expected {}",
                request.source_sri,
                fresh_object.path.display(),
                expected_object_dir.display()
            )));
        }
        self.populate_link_entry_with_stage_hook(
            request,
            Some(fresh_object.object_integrity.as_verified()),
            Some(&fresh_object.object_integrity),
            fresh_object
                .published_record
                .as_deref()
                .zip(fresh_object.published_record_identity),
            self.object_integrity_policy,
            post_stage,
            false,
        )
    }

    /// Populate the link entry of a local folder linked itself (see
    /// [`LinkedDirectoryEntryRequest`]). An entry already holding the
    /// link is reused; anything else at its path is replaced.
    pub fn populate_linked_directory_entry(
        &self,
        request: LinkedDirectoryEntryRequest,
    ) -> Result<LinkEntry, LpmError> {
        let total_start = std::time::Instant::now();
        let mut timings = LinkEntryTimings::default();
        let LinkedDirectoryEntryRequest {
            graph_key,
            source_sri,
            directory,
            platform,
        } = request;
        let final_dir = self.paths.link_dir(&graph_key);
        let graph_key_digest = graph_key.digest_hex();

        let reuse_check_start = std::time::Instant::now();
        if let Some(sidecar_mtime) =
            linked_directory_entry_mtime(&final_dir, &graph_key, &graph_key_digest, &directory)
        {
            timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
            return Ok(Self::reused_link_entry(
                final_dir,
                sidecar_mtime,
                total_start,
                timings,
            ));
        }

        let build_lock_wait_start = std::time::Instant::now();
        let _entry_lock = self.acquire_build_entry_lock(&graph_key_digest)?;
        timings.build_lock_wait_ns =
            nanos_between(build_lock_wait_start, std::time::Instant::now());
        if let Some(sidecar_mtime) =
            linked_directory_entry_mtime(&final_dir, &graph_key, &graph_key_digest, &directory)
        {
            timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
            return Ok(Self::reused_link_entry(
                final_dir,
                sidecar_mtime,
                total_start,
                timings,
            ));
        }
        timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();

        let populate_start = std::time::Instant::now();
        if let Some(parent) = final_dir.parent() {
            ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store links dir: {e}"))
            })?;
        }
        let tmp_dir = tmp_sibling(&final_dir);
        if tmp_dir.exists() {
            let _ = lpm_common::remove_path_entry(&tmp_dir);
        }
        create_tmp_dir_locked(&tmp_dir).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store tmp staging dir: {e}"
            ))
        })?;
        let staged = (|| -> Result<LinkMeta, LpmError> {
            let package_dir = link_entry_package_dir(&tmp_dir, &graph_key);
            if let Some(parent) = package_dir.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    LpmError::Store(format!(
                        "failed to create virtual-store link package parent at {}: {e}",
                        parent.display()
                    ))
                })?;
            }
            create_dir_symlink(&directory, &package_dir).map_err(|e| {
                LpmError::Store(format!(
                    "failed to link virtual-store entry {} to {}: {e}",
                    package_dir.display(),
                    directory.display()
                ))
            })?;
            let sidecar = LinkMeta::new(
                &graph_key,
                source_sri.as_str(),
                self.paths.relative_object_path(&source_sri)?,
                Vec::new(),
                Arc::clone(&platform),
            )
            .for_linked_directory();
            sidecar.write_to_unpublished(&tmp_dir)?;
            Ok(sidecar)
        })();
        let sidecar = match staged {
            Ok(sidecar) => sidecar,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(error);
            }
        };
        // Replaced only once its successor is staged, and swapped in, so a
        // process loading from the entry doesn't find it missing.
        let published = if final_dir.symlink_metadata().is_ok() {
            replace_entry(&tmp_dir, &final_dir)
        } else {
            std::fs::rename(&tmp_dir, &final_dir)
        };
        if let Err(error) = published {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(LpmError::Store(format!(
                "failed to publish virtual-store link entry at {}: {error}",
                final_dir.display()
            )));
        }
        let renamed = std::time::Instant::now();
        Ok(LinkEntry {
            link_dir: final_dir,
            freshly_populated: true,
            sidecar: Some(sidecar),
            timings: LinkEntryTimings {
                total_ms: renamed.duration_since(total_start).as_millis(),
                populate_ns: nanos_between(populate_start, renamed),
                ..timings
            },
        })
    }

    #[cfg(test)]
    fn populate_link_entry_inner(
        &self,
        request: LinkEntryRequest,
        verified_object_digest: Option<&VerifiedObjectIntegrity>,
        fresh_object_digest: Option<&FreshObjectIntegrity>,
        policy: ObjectIntegrityPolicy,
    ) -> Result<LinkEntry, LpmError> {
        self.populate_link_entry_with_stage_hook(
            request,
            verified_object_digest,
            fresh_object_digest,
            None,
            policy,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_link_entry_with_stage_hook(
        &self,
        request: LinkEntryRequest,
        verified_object_digest: Option<&VerifiedObjectIntegrity>,
        fresh_object_digest: Option<&FreshObjectIntegrity>,
        fresh_object_record: Option<(&ObjectRecord, RecordFileIdentity)>,
        policy: ObjectIntegrityPolicy,
        post_stage: Option<PostStageHook<'_>>,
        force_restage: bool,
    ) -> Result<LinkEntry, LpmError> {
        let total_start = std::time::Instant::now();
        let mut timings = LinkEntryTimings::default();
        let LinkEntryRequest {
            graph_key,
            source_sri,
            object_dir,
            deps,
            platform,
        } = request;

        let final_dir = self.paths.link_dir(&graph_key);
        let mut sri_check = [0u8; 64];
        if Integrity::decode_into(&source_sri, &mut sri_check).is_none() {
            let _ = Integrity::parse(&source_sri)?;
        }
        let cas_tree_digest = self
            .file_cas
            .as_ref()
            .map(|cas| cas.source_tree_digest(&object_dir, &source_sri))
            .transpose()?;
        let require_layout_snapshot = post_stage.is_some();
        let keeps_tool_output = graph_key.is_unshared() && !self.bypass_warm_index;
        let force_restage = force_restage || self.force_reverify;

        if force_restage {
            self.invalidate_warm_link_entry(&graph_key);
        }

        if !force_restage && final_dir.exists() {
            let graph_key_digest = graph_key.digest_hex();
            let (lock_path, existing_read_lock) =
                self.try_acquire_existing_build_entry_read_lock(&graph_key_digest)?;
            let reuse_check_start = std::time::Instant::now();
            let lock_held = matches!(existing_read_lock, ExistingBuildEntryReadLock::Held(_));
            let read_only_fs = matches!(
                existing_read_lock,
                ExistingBuildEntryReadLock::ReadOnlyFilesystem
            );
            let adopted_precheck = self.adopted_precheck_for(&final_dir, &source_sri);
            let not_local_source = verified_object_digest
                .and_then(VerifiedObjectIntegrity::uses_source_integrity)
                .unwrap_or_else(|| !has_local_source_sentinel(&object_dir));
            let check_result = link_entry_is_reusable(
                &final_dir,
                &graph_key,
                &object_dir,
                &source_sri,
                &deps,
                verified_object_digest,
                cas_tree_digest.as_deref(),
                policy,
                lock_held,
                self.clone_trust(),
                keeps_tool_output,
                require_layout_snapshot,
                adopted_precheck.as_ref(),
            );
            match check_result {
                Ok(Some(hit))
                    if lock_held
                        || read_only_fs
                        || (!lock_path.exists() && hit.deferred_heal.is_none()) =>
                {
                    timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                    let entry =
                        Self::reused_link_entry(final_dir, hit.sidecar_mtime, total_start, timings);
                    if !require_layout_snapshot
                        && hit.warm_index_eligible
                        && policy == ObjectIntegrityPolicy::Source
                        && not_local_source
                    {
                        self.record_warm_link_entry(
                            &graph_key,
                            &entry.link_dir,
                            &source_sri,
                            &deps,
                            false,
                            false,
                            adopted_precheck.as_ref(),
                            lock_held,
                        );
                    }
                    return Ok(entry);
                }
                // If we checked unlocked and saw a concurrent writer creating
                // the lock file or a verified hit that wants to heal its
                // snapshot, synchronize on the shared lock before writing or
                // deciding. Re-verify only the cheap metadata digest before
                // persisting an already-computed snapshot so content hashing
                // never runs twice. On read-only restored stores where lock
                // creation is rejected, a verified hit without a lock file
                // still succeeds.
                Ok(Some(hit)) if !lock_held => {
                    if let Ok(_entry_read_lock) =
                        self.acquire_build_entry_read_lock(&graph_key_digest)
                    {
                        if let Some(heal) = hit.deferred_heal {
                            let package_dir = link_entry_package_dir(&final_dir, &graph_key);
                            if final_dir.exists()
                                && package_dir.join("package.json").is_file()
                                && let Some(verified_sidecar_mtime) =
                                    apply_deferred_link_snapshot_heal(
                                        &final_dir,
                                        &package_dir,
                                        &graph_key,
                                        &source_sri,
                                        &deps,
                                        cas_tree_digest.as_deref(),
                                        &heal,
                                    )?
                            {
                                timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                                let entry = Self::reused_link_entry(
                                    final_dir,
                                    verified_sidecar_mtime,
                                    total_start,
                                    timings,
                                );
                                if !require_layout_snapshot
                                    && hit.warm_index_eligible
                                    && policy == ObjectIntegrityPolicy::Source
                                    && not_local_source
                                {
                                    self.record_warm_link_entry(
                                        &graph_key,
                                        &entry.link_dir,
                                        &source_sri,
                                        &deps,
                                        false,
                                        false,
                                        None,
                                        true,
                                    );
                                }
                                return Ok(entry);
                            }
                        }
                        if final_dir.exists()
                            && let Some(reverified) = link_entry_is_reusable(
                                &final_dir,
                                &graph_key,
                                &object_dir,
                                &source_sri,
                                &deps,
                                verified_object_digest,
                                cas_tree_digest.as_deref(),
                                policy,
                                true,
                                self.clone_trust(),
                                keeps_tool_output,
                                require_layout_snapshot,
                                None,
                            )?
                        {
                            timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                            let entry = Self::reused_link_entry(
                                final_dir,
                                reverified.sidecar_mtime,
                                total_start,
                                timings,
                            );
                            if !require_layout_snapshot
                                && reverified.warm_index_eligible
                                && policy == ObjectIntegrityPolicy::Source
                                && not_local_source
                            {
                                self.record_warm_link_entry(
                                    &graph_key,
                                    &entry.link_dir,
                                    &source_sri,
                                    &deps,
                                    false,
                                    false,
                                    None,
                                    true,
                                );
                            }
                            return Ok(entry);
                        }
                    } else if !lock_path.exists() {
                        timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                        return Ok(Self::reused_link_entry(
                            final_dir,
                            hit.sidecar_mtime,
                            total_start,
                            timings,
                        ));
                    }
                }
                Err(_) if !lock_held && !read_only_fs => {
                    let _entry_read_lock = self.acquire_build_entry_read_lock(&graph_key_digest)?;
                    if final_dir.exists()
                        && let Some(reverified) = link_entry_is_reusable(
                            &final_dir,
                            &graph_key,
                            &object_dir,
                            &source_sri,
                            &deps,
                            verified_object_digest,
                            cas_tree_digest.as_deref(),
                            policy,
                            true,
                            self.clone_trust(),
                            keeps_tool_output,
                            require_layout_snapshot,
                            None,
                        )?
                    {
                        timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                        return Ok(Self::reused_link_entry(
                            final_dir,
                            reverified.sidecar_mtime,
                            total_start,
                            timings,
                        ));
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => return Err(error),
            }
            timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
        }

        let build_lock_wait_start = std::time::Instant::now();
        let _entry_lock = self.acquire_build_entry_lock(&graph_key.digest_hex())?;
        timings.build_lock_wait_ns =
            nanos_between(build_lock_wait_start, std::time::Instant::now());

        // Mirrors the v1 store's "incomplete-on-disk → replace" recovery
        // (lib.rs:303-315). Without it, a crash mid-populate leaves a
        // partial `links/<graph-key>/` that either masquerades as complete
        // (sidecar lingered, but the package dir got truncated) or causes
        // the subsequent rename to hard-fail with ENOTEMPTY against a
        // non-empty leftover. The stale entry stays in place until its
        // replacement is staged, and is then swapped with it
        // ([`replace_entry`]), so a project linking it doesn't find it
        // missing.
        let mut stale_entry = false;
        if final_dir.exists() {
            if !force_restage {
                let reuse_check_start = std::time::Instant::now();
                if let Some(hit) = link_entry_is_reusable(
                    &final_dir,
                    &graph_key,
                    &object_dir,
                    &source_sri,
                    &deps,
                    verified_object_digest,
                    cas_tree_digest.as_deref(),
                    policy,
                    true,
                    self.clone_trust(),
                    keeps_tool_output,
                    require_layout_snapshot,
                    None,
                )? {
                    let sidecar_mtime = hit.sidecar_mtime;
                    timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
                    return Ok(Self::reused_link_entry(
                        final_dir,
                        sidecar_mtime,
                        total_start,
                        timings,
                    ));
                }
                timings.reuse_check_ms = reuse_check_start.elapsed().as_millis();
            }
            stale_entry = true;
        }

        // Held until after the writer slot is released (locals drop in
        // reverse): if this is the last hold on the copies, dropping it joins
        // their workers, which may be waiting for a writer slot.
        #[cfg(unix)]
        let link_preclones = self.link_preclones();
        let local_source = has_local_source_sentinel(&object_dir);
        if stale_entry && local_source {
            // A local folder's copy refreshed: the expected way an entry of
            // one goes stale.
            tracing::debug!(
                target = %final_dir.display(),
                "virtual store: replacing a local folder's link entry with its refreshed copy"
            );
        } else if stale_entry && force_restage {
            tracing::debug!(
                target = %final_dir.display(),
                "virtual store: force-restaging link entry"
            );
        } else if stale_entry {
            tracing::warn!(
                target = %final_dir.display(),
                "virtual store: incomplete or stale link entry; replacing it"
            );
        }
        // Option B (Hybrid Smart Rename on non-reflink Linux volumes like ext4):
        // when this is a fresh scriptless unpatched registry object on ext4,
        // move `objects/<sri>/` directly into `tmp_dir/node_modules/<pkg>/`
        // via `rename()` instead of byte-copying every file, eliminating the
        // 2x disk-write amplification without sharing any inodes.
        let populate_start = std::time::Instant::now();
        #[cfg(unix)]
        let has_link_preclones = link_preclones.is_some();
        #[cfg(not(unix))]
        let has_link_preclones = false;
        let can_try_direct_rename = self.uses_direct_link_rename()
            && !has_link_preclones
            && !local_source
            && !graph_key.is_unshared()
            && policy == ObjectIntegrityPolicy::Source
            && post_stage.is_none()
            && !require_layout_snapshot
            && !stale_entry
            && !deps.iter().any(|dep| dep.local == graph_key.name())
            && super::integrity::is_real_directory(&object_dir)
            && object_dir.join("skills").symlink_metadata().is_err()
            && object_dir
                .join(".lpm-security.json")
                .symlink_metadata()
                .is_err()
            && super::warm_index::inspect_package_manifest_is_scriptless(&object_dir)
                .is_some_and(|(scriptless, _)| scriptless);
        let known_scriptless = can_try_direct_rename;
        // Acquire object-move and adopted-source build-entry read locks BEFORE
        // taking `_volume_populate_permit` so the lock order is strictly
        // `build_entry_lock(own) -> object_move_lock -> build_entry_read_lock(adopted) -> volume_populate_permit`,
        // eliminating any AB-BA deadlock on serialized volumes (such as
        // overlayfs-on-btrfs or macOS reading a restored Linux store).
        let move_write_guard = if can_try_direct_rename {
            self.object_move_lock(&source_sri).try_write().ok()
        } else {
            None
        };
        let adopt_process_lock = if move_write_guard.is_some() {
            self.try_acquire_object_adopt_lock(&source_sri)
                .ok()
                .flatten()
        } else {
            None
        };
        let original_adopt_record = if move_write_guard.is_some() && adopt_process_lock.is_some() {
            if let Some((fresh_rec, fresh_id)) = fresh_object_record
                && fresh_rec.adopted_link_pkg_dir.is_none()
                && fresh_rec.tree_snapshot.metadata_basis == MetadataBasis::Strict
                && fresh_rec.source_sri == source_sri
                && fresh_rec.object_integrity == source_object_integrity(&source_sri)
                && super::integrity::is_real_directory(&object_dir)
                && fresh_id.matches_object_dir(&object_dir)
            {
                Some(fresh_rec.clone())
            } else {
                read_object_record(&object_dir).filter(|record| {
                    record.adopted_link_pkg_dir.is_none()
                        && record.tree_snapshot.metadata_basis == MetadataBasis::Strict
                        && record.source_sri == source_sri
                        && record.object_integrity == source_object_integrity(&source_sri)
                        && super::integrity::is_real_directory(&object_dir)
                })
            }
        } else {
            None
        };
        let (move_write_guard, adopt_process_lock) = if original_adopt_record.is_some() {
            (move_write_guard, adopt_process_lock)
        } else {
            drop(adopt_process_lock);
            drop(move_write_guard);
            (None, None)
        };
        let needs_force_deep_verify = self.force_reverify
            && fresh_object_digest.is_none()
            && !local_source
            && !self.is_force_verified_sri(&source_sri);
        let _move_read_guard =
            if move_write_guard.is_none() && (self.file_cas.is_none() || needs_force_deep_verify) {
                Some(
                    self.object_move_lock(&source_sri)
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            } else {
                None
            };
        let mut _adopted_source_read_lock = None;
        let mut adopted_self_record: Option<ObjectRecord> = None;
        // Hold the blocking shared per-SRI adopt lock whenever we are NOT
        // adopting `source_sri` ourselves — even if `objects/<sri>` currently
        // exists — so another process cannot direct-rename `objects/<sri>` away
        // mid-copy, and so we wait cleanly if another process is mid-adoption,
        // `force_reverify` replacement, or `backfill_security_cache_if_enabled`.
        // Exclusive `adopt-<sri>.lock` writers never hold a `build_entry_lock`
        // (and adopters only non-blocking `try_lock`), so no deadlock is possible.
        let _adopt_wait_lock =
            if move_write_guard.is_none() && (self.file_cas.is_none() || needs_force_deep_verify) {
                self.acquire_object_adopt_read_lock_or_readonly(&source_sri)?
            } else {
                None
            };
        let force_verify_segment = if needs_force_deep_verify {
            self.paths
                .relative_object_path(&source_sri)?
                .strip_prefix("objects/")
                .map(str::to_owned)
        } else {
            None
        };
        if let Some(segment) = force_verify_segment.as_deref()
            && object_dir.symlink_metadata().is_ok()
        {
            let outcome = self.verify_object_dir_deep(&object_dir, segment)?;
            if let Some(issue) = outcome.issue {
                return Err(LpmError::Store(format!(
                    "{issue} (re-run `lpm install --force` online to re-fetch)"
                )));
            }
            self.note_force_verified_sri(&source_sri);
        }
        let adopted_copy_source = if move_write_guard.is_none()
            && self.file_cas.is_none()
            && !super::integrity::is_real_directory(&object_dir)
        {
            let Some(mut record) = read_object_record(&object_dir).filter(|record| {
                record.adopted_link_pkg_dir.is_some()
                    && record.source_sri == source_sri
                    && record.object_integrity == source_object_integrity(&source_sri)
            }) else {
                return Err(LpmError::Store(format!(
                    "virtual-store object missing for {} at {}",
                    source_sri,
                    object_dir.display()
                )));
            };
            // Acquire the adopted link's build-entry read lock for cross-process
            // synchronization BEFORE resolving `adopted_dir`: if Process A is
            // mid-adoption (holding the exclusive lock on `key1`), this waits
            // cleanly until `rename(tmp_dir, final_dir)` completes or rolls back,
            // and prevents concurrent replacement while we verify and copy.
            let pre_acquired_digest = record
                .adopted_link_graph_key_digest
                .as_deref()
                .filter(|digest| *digest != graph_key.digest_hex())
                .map(str::to_owned);
            if let Some(digest) = pre_acquired_digest.as_deref() {
                _adopted_source_read_lock =
                    self.acquire_build_entry_read_lock_or_readonly(digest)?;
            }
            if super::integrity::is_real_directory(&object_dir) {
                // Adopting process rolled back and restored `objects/<sri>`
                // while we waited on its build lock.
                _adopted_source_read_lock = None;
                None
            } else {
                let Some((adopted_dir, _, adopted_key_digest, _)) =
                    super::object_record::resolve_adopted_link_details(self.paths.root(), &record)
                else {
                    if pre_acquired_digest.is_some() {
                        remove_object_record_best_effort(&object_dir);
                    }
                    return Err(LpmError::Store(format!(
                        "virtual-store object missing for {} at {}",
                        source_sri,
                        object_dir.display()
                    )));
                };
                if _adopted_source_read_lock.is_none()
                    && adopted_key_digest != graph_key.digest_hex()
                {
                    _adopted_source_read_lock =
                        self.acquire_build_entry_read_lock_or_readonly(&adopted_key_digest)?;
                }
                if let Some(segment) = force_verify_segment.as_deref()
                    && !self.is_force_verified_sri(&source_sri)
                {
                    let outcome = self.verify_adopted_object_deep(segment)?;
                    if let Some(issue) = outcome.issue {
                        return Err(LpmError::Store(format!(
                            "{issue} (re-run `lpm install --force` online to re-fetch)"
                        )));
                    }
                    self.note_force_verified_sri(&source_sri);
                }
                if record.tree_snapshot.metadata_basis == MetadataBasis::StructuralWindow {
                    if !verify_structural_window_record(&adopted_dir, &record, policy, true)? {
                        remove_object_record_best_effort(&object_dir);
                        return Err(LpmError::Store(format!(
                            "virtual-store adopted object metadata mismatch at {}",
                            adopted_dir.display()
                        )));
                    }
                } else {
                    let actual_metadata = compute_tree_metadata_integrities(&adopted_dir)?;
                    if actual_metadata.metadata != record.tree_snapshot.metadata_integrity {
                        let os_junk_only =
                            super::tree_hash::compute_tree_metadata_integrity_ignoring_os_junk(
                                &adopted_dir,
                            )
                            .is_ok_and(|clean| clean == record.tree_snapshot.metadata_integrity);
                        if os_junk_only {
                            strip_root_os_junk_files(&adopted_dir);
                        } else {
                            // Support `actions/cache` / tar restores that bump `st_ctime`
                            // without modifying file bytes: verify against `metadata_no_ctime`
                            // (when trusted) or full cryptographic `content_integrity`
                            // (when a tree content baseline exists).
                            let restored_trusted = trust_restored_store_enabled(policy)
                                && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                                    == Some(actual_metadata.metadata_no_ctime.as_str());
                            if !restored_trusted {
                                let has_tree_content_baseline =
                                    record.tree_snapshot.content_integrity
                                        != source_object_integrity(&record.source_sri);
                                if !has_tree_content_baseline {
                                    remove_object_record_best_effort(&object_dir);
                                    return Err(LpmError::Store(format!(
                                        "virtual-store adopted object metadata mismatch at {}",
                                        adopted_dir.display()
                                    )));
                                }
                                let schema = record.tree_snapshot.content_schema();
                                let actual_tree = compute_object_tree_integrities_for_schema(
                                    &adopted_dir,
                                    schema,
                                )?;
                                if actual_tree.content != record.tree_snapshot.content_integrity {
                                    remove_object_record_best_effort(&object_dir);
                                    return Err(LpmError::Store(format!(
                                        "virtual-store adopted object metadata mismatch at {}",
                                        adopted_dir.display()
                                    )));
                                }
                                // Content matches bit-for-bit (pure ctime/metadata shift);
                                // heal `record.tree_snapshot` metadata digest so future
                                // copies hit the fast metadata check.
                                record.tree_snapshot.reset_to_strict_metadata(
                                    actual_tree.metadata,
                                    actual_tree.metadata_no_ctime,
                                );
                                let _ = replace_object_record(&object_dir, &record);
                            }
                        }
                    }
                }
                if adopted_key_digest == graph_key.digest_hex() {
                    adopted_self_record = Some(record);
                }
                Some(adopted_dir)
            }
        } else {
            None
        };
        if let Some(segment) = force_verify_segment.as_deref()
            && !self.is_force_verified_sri(&source_sri)
        {
            let outcome = self.verify_object_dir_deep(&object_dir, segment)?;
            if let Some(issue) = outcome.issue {
                return Err(LpmError::Store(format!(
                    "{issue} (re-run `lpm install --force` online to re-fetch)"
                )));
            }
            self.note_force_verified_sri(&source_sri);
        }
        if self.file_cas.is_none()
            && adopted_copy_source.is_none()
            && !super::integrity::is_real_directory(&object_dir)
        {
            return Err(LpmError::Store(format!(
                "virtual-store object directory is missing or not a real directory at {}",
                object_dir.display()
            )));
        }
        #[cfg(target_os = "macos")]
        let _volume_populate_permit = move_write_guard.is_none().then(|| {
            let (permit, wait_ns) = timed_volume_populate_permit();
            timings.populate_gate_wait_ns = wait_ns;
            permit
        });
        #[cfg(target_os = "linux")]
        let _volume_populate_permit =
            (move_write_guard.is_none() && self.needs_linux_populate_cap()).then(|| {
                let (permit, wait_ns) = timed_volume_populate_permit();
                timings.populate_gate_wait_ns = wait_ns;
                permit
            });
        // The copy is taken once the entry has a writer slot, which gives a
        // copy in progress that much longer to finish. Waiting for one holds
        // this slot, but its worker took the other before starting it, so
        // the wait always ends. A local source is replaced in place under one
        // integrity, so only a registry object's earlier copy can stand in
        // for copying it now.
        #[cfg(unix)]
        let taken_copy = match link_preclones.as_deref() {
            Some(preclones) if !local_source => {
                let (taken, wait_ns) = preclones.take(&object_dir);
                timings.preclone_wait_ns = wait_ns;
                taken
            }
            _ => None,
        };
        let freshly_validated = fresh_object_digest.is_some()
            || verified_object_digest.is_some()
            || (self.force_reverify && self.is_force_verified_sri(&source_sri));
        let materialize_dir = self
            .file_cas
            .as_ref()
            .map(|cas| cas.link_materialization_source(&object_dir, &source_sri, freshly_validated))
            .transpose()?;
        let materialize_dir = materialize_dir
            .as_deref()
            .or(adopted_copy_source.as_deref())
            .unwrap_or(&object_dir);

        if let Some(parent) = final_dir.parent() {
            ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store links dir: {e}"))
            })?;
        }

        let sidecar_dir_relpath = self.paths.relative_object_path(&source_sri)?;
        let tmp_dir = tmp_sibling(&final_dir);
        if tmp_dir.exists() {
            let _ = lpm_common::remove_path_entry(&tmp_dir);
        }
        if let Err(e) = create_tmp_dir_locked(&tmp_dir) {
            if e.kind() == std::io::ErrorKind::NotFound
                && let Some(parent) = final_dir.parent()
            {
                invalidate_hardened_store_tier(parent);
                ensure_store_tier_dir_locked_once(parent).map_err(|err| {
                    LpmError::Store(format!("failed to create virtual-store links dir: {err}"))
                })?;
                create_tmp_dir_locked(&tmp_dir).map_err(|err| {
                    LpmError::Store(format!(
                        "failed to create virtual-store tmp staging dir: {err}"
                    ))
                })?;
            } else {
                return Err(LpmError::Store(format!(
                    "failed to create virtual-store tmp staging dir: {e}"
                )));
            }
        }

        // Two-phase crash-consistent adoption: write `adopted_link_pkg_dir`
        // into `object.json` BEFORE moving `objects/<sri>`, backed by a RAII
        // Drop guard that restores both `objects/<sri>` and the original
        // `ObjectRecord` on ANY error or early `?` return before final publish.
        struct DirectRenameGuard<'a> {
            object_dir: &'a Path,
            staged_pkg_dir: PathBuf,
            original_record: ObjectRecord,
            adopted_record: ObjectRecord,
            adopted_record_identity: Option<RecordFileIdentity>,
            moved: bool,
            armed: bool,
        }
        impl DirectRenameGuard<'_> {
            fn rollback_now(&mut self) {
                if !self.armed {
                    return;
                }
                self.armed = false;
                if self.moved
                    || (self.staged_pkg_dir.exists()
                        && !super::integrity::is_real_directory(self.object_dir))
                {
                    let restored = rename_entry_with_retry(
                        &self.staged_pkg_dir,
                        self.object_dir,
                        &[5, 15, 50, 150, 450],
                    )
                    .is_ok();
                    self.moved = false;
                    if restored {
                        let _ = replace_object_record(self.object_dir, &self.original_record);
                    } else if !self.object_dir.exists()
                        && read_object_record(self.object_dir).as_ref()
                            == Some(&self.adopted_record)
                    {
                        remove_object_record_best_effort(self.object_dir);
                    }
                    // If `self.object_dir.exists()` despite rename failure, a
                    // concurrent publisher re-extracted `objects/<sri>` and owns
                    // `ObjectRecord` — do not overwrite it with our stale record.
                } else if self.object_dir.exists()
                    && read_object_record(self.object_dir).as_ref() == Some(&self.adopted_record)
                {
                    let _ = replace_object_record(self.object_dir, &self.original_record);
                }
            }
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for DirectRenameGuard<'_> {
            fn drop(&mut self) {
                self.rollback_now();
            }
        }

        let staged_pkg_dir = tmp_dir.join(LINK_NODE_MODULES).join(graph_key.name());
        let mut rename_guard = if let Some(original_record) = original_adopt_record {
            let mut adopted_record = original_record.clone();
            adopted_record.adopted_link_pkg_dir = Some(format!(
                "{LINKS_DIR}/{}/{LINK_NODE_MODULES}/{}",
                graph_key.dir_name(),
                graph_key.name()
            ));
            adopted_record.adopted_link_graph_key_digest = Some(graph_key.digest_hex());
            if let Ok(adopted_record_identity) =
                replace_object_record_with_identity(&object_dir, &adopted_record)
            {
                self.record_object_meta_index_dirty(&object_dir);
                Some(DirectRenameGuard {
                    object_dir: &object_dir,
                    staged_pkg_dir: staged_pkg_dir.clone(),
                    original_record,
                    adopted_record,
                    adopted_record_identity,
                    moved: false,
                    armed: true,
                })
            } else {
                None
            }
        } else {
            None
        };

        // Run the atomic-staging body in a closure so a single error
        // path can clean up the tmp dir uniformly. Anything that
        // fails inside `populate_into` restores `objects/<sri>` via
        // `rename_guard`, removes `tmp_dir`, and surfaces the error.
        let result = populate_into(
            &tmp_dir,
            &graph_key,
            PopulateObject {
                dir: &object_dir,
                materialize_dir,
                source_sri: &source_sri,
                sidecar_relpath: &sidecar_dir_relpath,
                policy,
                fresh_object_integrity: fresh_object_digest,
                tree_digest: cas_tree_digest.as_deref(),
                allow_parallel_files: !self.uses_serialized_volume_metadata(),
                local_source,
                records_clone_change_times: self.records_clone_change_times(),
                // Replacing an edited entry shows something edits this
                // package in place, possibly from a process that never sees
                // the links again, so its replacement is walked on reuse.
                records_clone_guard: self.trusts_clone_guards() && !stale_entry,
                records_strict_guard: self.clone_trust().non_racy_guard && !stale_entry,
                #[cfg(unix)]
                taken_copy,
                direct_rename_record: rename_guard.as_ref().map(|g| &g.original_record),
                #[cfg(target_os = "linux")]
                direct_rename_exdev_latch: (super::fs_util::linux_copy::statfs_type_cached(
                    self.paths.root(),
                ) != Some(
                    super::fs_util::linux_copy::OVERLAYFS_SUPER_MAGIC,
                ))
                .then_some(self.linux_direct_link_rename_exdev.as_ref()),
            },
            &deps,
            &platform,
        );

        let (
            mut sidecar,
            object_integrity,
            did_direct_rename,
            materialized_metadata,
            has_layout_override,
            has_snapshot,
            mut snapshot_is_embedded,
        ) = match result {
            Ok(populated) => {
                populated.timings.record_into(&mut timings);
                if let Some(guard) = rename_guard.as_mut() {
                    if populated.did_direct_rename {
                        guard.moved = true;
                    } else {
                        guard.rollback_now();
                    }
                }
                (
                    populated.sidecar,
                    populated.object_integrity,
                    populated.did_direct_rename,
                    populated.materialized_metadata,
                    populated.has_layout_override,
                    populated.has_snapshot,
                    populated.snapshot_is_embedded,
                )
            }
            Err(e) => {
                if let Some(guard) = rename_guard.as_mut() {
                    guard.rollback_now();
                }
                drop(adopt_process_lock);
                drop(move_write_guard);
                let _ = lpm_common::remove_path_entry(&tmp_dir);
                return Err(e);
            }
        };

        let mut post_stage_modified = false;
        if let Some(hook) = post_stage {
            let staging_pkg_dir = tmp_dir.join(LINK_NODE_MODULES).join(graph_key.name());
            let pristine_for_hook = adopted_copy_source.as_deref().unwrap_or(&object_dir);
            let staged_result = (|| -> Result<(), LpmError> {
                if hook(&staging_pkg_dir, pristine_for_hook)? {
                    post_stage_modified = true;
                    let actual_patched = compute_object_tree_integrities(&staging_pkg_dir)?;
                    sidecar.set_tree_snapshot(Some(build_tree_snapshot_with_layout_content(
                        &object_integrity,
                        &actual_patched,
                    )));
                    snapshot_is_embedded =
                        sidecar.write_to_with_snapshot_fallback(&tmp_dir, true)?;
                    if snapshot_is_embedded {
                        let _ = std::fs::remove_file(
                            tmp_dir.join(super::integrity::TREE_SNAPSHOT_FILENAME),
                        );
                    }
                }
                Ok(())
            })();
            if let Err(e) = staged_result {
                if let Some(guard) = rename_guard.as_mut() {
                    guard.rollback_now();
                }
                drop(adopt_process_lock);
                drop(move_write_guard);
                let _ = lpm_common::remove_path_entry(&tmp_dir);
                return Err(e);
            }
        }

        // Strip any `.lpm-security.json` that a concurrent security-enabled
        // process may have backfilled between `can_try_direct_rename` and
        // taking `move_write_guard`, right before final atomic publish.
        if did_direct_rename {
            let _ = std::fs::remove_file(staged_pkg_dir.join(".lpm-security.json"));
        }
        let rename_start = std::time::Instant::now();
        let replacing = stale_entry && final_dir.symlink_metadata().is_ok();
        // If we are replacing the link entry that currently holds the adopted
        // object for `source_sri` AND our replacement modified the package tree
        // (e.g. a patch hook or self-dep), promote the verified pristine
        // `adopted_dir` back to `objects/<sri>` before swapping `final_dir` so
        // `ObjectRecord` never points at a patched tree.
        if replacing
            && (post_stage_modified || materialized_metadata.is_none())
            && let (Some(adopted_dir), Some(mut self_record)) =
                (adopted_copy_source.as_deref(), adopted_self_record.take())
        {
            let promote_tmp = tmp_sibling(&object_dir);
            let _ = lpm_common::remove_path_entry(&promote_tmp);
            if let Some(parent) = object_dir.parent() {
                ensure_store_tier_dir_locked_once(parent).map_err(|e| {
                    LpmError::Store(format!("failed to ensure virtual-store objects dir: {e}"))
                })?;
            }
            let promoted_meta = materialize_into_with_integrity(
                adopted_dir,
                &promote_tmp,
                false,
                false,
                !self.uses_serialized_volume_metadata(),
            )?;
            let promoted_meta = match promoted_meta {
                Some(digests) => digests,
                None => compute_tree_metadata_integrities(&promote_tmp)?,
            };
            if rename_entry_with_retry(&promote_tmp, &object_dir, &[5, 15, 50, 150]).is_ok() {
                self_record.adopted_link_pkg_dir = None;
                self_record.adopted_link_graph_key_digest = None;
                self_record.tree_snapshot.reset_to_strict_metadata(
                    promoted_meta.metadata,
                    promoted_meta.metadata_no_ctime,
                );
                if replace_object_record(&object_dir, &self_record).is_ok() {
                    self.record_object_meta_index_dirty(&object_dir);
                }
            } else {
                let _ = lpm_common::remove_path_entry(&promote_tmp);
            }
        }
        let rename_result = if replacing {
            replace_entry(&tmp_dir, &final_dir)
        } else {
            rename_entry_with_retry(&tmp_dir, &final_dir, &[5, 15, 50, 150])
        };
        let renamed = std::time::Instant::now();
        timings.rename_ms = renamed.duration_since(rename_start).as_millis();
        match rename_result {
            Ok(()) => {
                let mut adopted_record_ok = did_direct_rename;
                if let Some(guard) = rename_guard.as_mut() {
                    guard.disarm();
                    // Post-publish verification under the exclusive per-SRI
                    // adopt lock: verify via one `lstat` that our adopted
                    // record is still intact (restoring it if a racing
                    // prevalidator removed it during the move window).
                    if did_direct_rename && !super::integrity::is_real_directory(&object_dir) {
                        let record_intact = guard
                            .adopted_record_identity
                            .is_some_and(|id| id.matches_object_dir(&object_dir))
                            || (guard.adopted_record_identity.is_none()
                                && read_object_record(&object_dir).as_ref()
                                    == Some(&guard.adopted_record));
                        if !record_intact {
                            adopted_record_ok =
                                replace_object_record(&object_dir, &guard.adopted_record).is_ok();
                        }
                    }
                } else if replacing
                    && let (Some(mut self_record), Some(new_meta)) =
                        (adopted_self_record.take(), materialized_metadata)
                {
                    // Replacing a stale adopted link entry swapped in freshly
                    // copied inodes with new `st_ctime`s; update `ObjectRecord`
                    // while still holding `_entry_lock` so future copies and
                    // `cache prune` observe the new tree metadata integrity.
                    self_record
                        .tree_snapshot
                        .reset_to_strict_metadata(new_meta.metadata, new_meta.metadata_no_ctime);
                    if replace_object_record(&object_dir, &self_record).is_ok() {
                        self.record_object_meta_index_dirty(&object_dir);
                    }
                }
                if !local_source
                    && !stale_entry
                    && !require_layout_snapshot
                    && !post_stage_modified
                    && !has_layout_override
                    && has_snapshot
                    && policy == ObjectIntegrityPolicy::Source
                {
                    self.queue_cold_warm_link_entry(
                        &graph_key,
                        &final_dir,
                        &source_sri,
                        &deps,
                        known_scriptless,
                        adopted_record_ok,
                        snapshot_is_embedded,
                    );
                }
                drop(adopt_process_lock);
                drop(move_write_guard);
                Ok(LinkEntry {
                    link_dir: final_dir,
                    freshly_populated: true,
                    sidecar: Some(sidecar),
                    timings: LinkEntryTimings {
                        total_ms: renamed.duration_since(total_start).as_millis(),
                        populate_ns: nanos_between(populate_start, renamed),
                        ..timings
                    },
                })
            }
            Err(error) if replacing => {
                if let Some(guard) = rename_guard.as_mut() {
                    guard.rollback_now();
                }
                drop(adopt_process_lock);
                drop(move_write_guard);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                Err(LpmError::Store(format!(
                    "failed to replace virtual-store link entry at {}: {error}",
                    final_dir.display()
                )))
            }
            Err(e) => {
                let recovery_start = std::time::Instant::now();
                if !force_restage
                    && let Some(hit) = link_entry_is_reusable(
                        &final_dir,
                        &graph_key,
                        &object_dir,
                        &source_sri,
                        &deps,
                        verified_object_digest,
                        cas_tree_digest.as_deref(),
                        policy,
                        true,
                        self.clone_trust(),
                        keeps_tool_output,
                        require_layout_snapshot,
                        None,
                    )?
                {
                    let sidecar_mtime = hit.sidecar_mtime;
                    // Concurrent install beat us — restore the moved object dir
                    // and original record, discard our stage, and refresh the
                    // existing sidecar's mtime when stale.
                    if let Some(guard) = rename_guard.as_mut() {
                        guard.rollback_now();
                    }
                    drop(adopt_process_lock);
                    drop(move_write_guard);
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    let touch_start = std::time::Instant::now();
                    if should_touch_sidecar(sidecar_mtime) {
                        let sidecar_path = final_dir.join(LINK_META_FILENAME);
                        if let Err(e) = LinkMeta::touch_on_disk(&sidecar_path) {
                            tracing::debug!("virtual store: race-loss touch failed: {e}");
                        }
                        timings.touch_ns = timings
                            .touch_ns
                            .saturating_add(touch_start.elapsed().as_nanos());
                    }
                    let recovered = std::time::Instant::now();
                    timings.collision_recovery_ms = timings
                        .collision_recovery_ms
                        .saturating_add(recovered.duration_since(recovery_start).as_millis());
                    return Ok(LinkEntry {
                        link_dir: final_dir,
                        freshly_populated: false,
                        sidecar: None,
                        timings: LinkEntryTimings {
                            total_ms: recovered.duration_since(total_start).as_millis(),
                            populate_ns: nanos_between(populate_start, recovered),
                            ..timings
                        },
                    });
                }
                if final_dir.symlink_metadata().is_ok() {
                    // Final dir exists but is incomplete or stale. Swap the
                    // staged entry in once; a third attempt won't change
                    // filesystem-level failures such as permission errors.
                    tracing::warn!(
                        target = %final_dir.display(),
                        "virtual store: rename hit incomplete or stale leftover; replacing it once"
                    );
                    timings.collision_recovery_ms = timings
                        .collision_recovery_ms
                        .saturating_add(recovery_start.elapsed().as_millis());
                    let retry_rename_start = std::time::Instant::now();
                    // Swapped, so a process loading from the entry doesn't
                    // find it missing.
                    let retry_rename_result = replace_entry(&tmp_dir, &final_dir);
                    let renamed = std::time::Instant::now();
                    timings.rename_ms = timings
                        .rename_ms
                        .saturating_add(renamed.duration_since(retry_rename_start).as_millis());
                    return match retry_rename_result {
                        Ok(()) => {
                            if let Some(guard) = rename_guard.as_mut() {
                                guard.disarm();
                                if did_direct_rename
                                    && !super::integrity::is_real_directory(&object_dir)
                                    && read_object_record(&object_dir).as_ref()
                                        != Some(&guard.adopted_record)
                                {
                                    let _ =
                                        replace_object_record(&object_dir, &guard.adopted_record);
                                }
                            }
                            drop(adopt_process_lock);
                            drop(move_write_guard);
                            Ok(LinkEntry {
                                link_dir: final_dir,
                                freshly_populated: true,
                                sidecar: Some(sidecar),
                                timings: LinkEntryTimings {
                                    total_ms: renamed.duration_since(total_start).as_millis(),
                                    populate_ns: nanos_between(populate_start, renamed),
                                    ..timings
                                },
                            })
                        }
                        Err(e) => {
                            if let Some(guard) = rename_guard.as_mut() {
                                guard.rollback_now();
                            }
                            drop(adopt_process_lock);
                            drop(move_write_guard);
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                            Err(LpmError::Store(format!(
                                "failed to atomically install virtual-store link entry on retry: {e}"
                            )))
                        }
                    };
                }
                if let Some(guard) = rename_guard.as_mut() {
                    guard.rollback_now();
                }
                drop(adopt_process_lock);
                drop(move_write_guard);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                Err(LpmError::Store(format!(
                    "failed to atomically install virtual-store link entry: {e}"
                )))
            }
        }
    }

    fn reused_link_entry(
        final_dir: PathBuf,
        sidecar_mtime: Option<std::time::SystemTime>,
        total_start: std::time::Instant,
        mut timings: LinkEntryTimings,
    ) -> LinkEntry {
        if should_touch_sidecar(sidecar_mtime) {
            let sidecar_path = final_dir.join(LINK_META_FILENAME);
            let touch_start = std::time::Instant::now();
            if let Err(error) = LinkMeta::touch_on_disk(&sidecar_path) {
                tracing::debug!("virtual store: cache-hit touch failed: {error}");
            }
            timings.touch_ns = timings
                .touch_ns
                .saturating_add(touch_start.elapsed().as_nanos());
        }
        LinkEntry {
            link_dir: final_dir,
            freshly_populated: false,
            sidecar: None,
            timings: LinkEntryTimings {
                total_ms: total_start.elapsed().as_millis(),
                ..timings
            },
        }
    }

    // ── Read API ─────────────────────────────────────────────────────

    /// Iterate every link-entry directory under `links/` that has a
    /// readable `.lpm-link-meta.json` sidecar.
    ///
    /// Yields `(link_dir, sidecar)` tuples in directory-iteration order
    /// (filesystem-defined, not sorted — callers that need stable order
    /// sort downstream).
    ///
    /// Skips:
    /// - Non-directories at the `links/` level (defensive — a stray
    ///   file there isn't a link entry).
    /// - **Symlinks at the `links/` level.** The store writer never
    ///   creates symlinks at `links/<entry>`; one appearing here is a
    ///   tamper / corruption signal that an outside-store path could
    ///   resolve into the v2 enumeration. Symlinks are refused with a
    ///   `tracing::warn` so callers (cache prune, rebuild lookup) never
    ///   see a poisoned entry whose deletion target would resolve
    ///   outside the store.
    /// - Directories with a missing or malformed sidecar (mid-write
    ///   tmp dirs from a crashed populate, prune leftovers, etc.).
    ///   These get a debug trace; callers see them as absent rather
    ///   than failing the whole walk.
    ///
    /// Used by [`Self::find_link_package_dir`] (rebuild's
    /// transitive-package lookup) and by `lpm cache prune`. Walking
    /// the directory listing is cheap at any reasonable cache size
    /// (~1 ms for 10k entries on macOS APFS) so neither caller caches.
    pub fn iter_link_entries(
        &self,
    ) -> Result<impl Iterator<Item = (PathBuf, LinkMeta)> + '_, LpmError> {
        let links_root = self.paths.links_root();
        if !links_root.exists() {
            // Empty store (or a fresh `~/.lpm/` on an upgrade-in-place
            // user with no v2 installs yet) — return an empty iterator.
            return Ok(
                Box::new(std::iter::empty()) as Box<dyn Iterator<Item = (PathBuf, LinkMeta)>>
            );
        }
        let read_dir = std::fs::read_dir(&links_root).map_err(|e| {
            LpmError::Store(format!(
                "failed to enumerate virtual-store links root at {}: {e}",
                links_root.display()
            ))
        })?;
        let iter = read_dir.filter_map(|entry| {
            let entry = entry.ok()?;
            // A stage, or an old entry a replacement left, keeps a sidecar
            // but is no entry.
            if super::fs_util::is_staging_dir_name(&entry.file_name()) {
                return None;
            }
            let link_dir = entry.path();
            let file_type = entry.file_type().ok()?;
            if dir_entry_is_symlink_or_junction(&entry, &file_type) {
                tracing::warn!(
                    "virtual store: refusing symlinked link entry at {} (store writer never creates symlinks here; tamper signal)",
                    link_dir.display()
                );
                return None;
            }
            if !file_type.is_dir() {
                return None;
            }
            match LinkMeta::read_from(&link_dir) {
                Ok(meta) => Some((link_dir, meta)),
                Err(e) => {
                    tracing::debug!(
                        "virtual store: skipping {}: sidecar unreadable ({e})",
                        link_dir.display()
                    );
                    None
                }
            }
        });
        Ok(Box::new(iter) as Box<dyn Iterator<Item = (PathBuf, LinkMeta)>>)
    }

    /// Verify-specific enumeration of every v2 link directory.
    ///
    /// Unlike [`Self::iter_link_entries`], this surfaces sidecar
    /// read/parse/schema/validation failures as `Err` entries instead
    /// of silently filtering them out — a corrupt sidecar is itself a
    /// store-integrity problem that `lpm store verify` must report.
    /// Non-directory children of `links/` are still filtered (a stray
    /// file isn't a link entry to begin with), and symlinks at the
    /// `links/` level surface as a corruption Err so verify reports
    /// them rather than dereferencing into an outside-store path.
    pub fn iter_link_entries_for_verify(&self) -> Result<Vec<VerifyLinkEntry>, LpmError> {
        let links_root = self.paths.links_root();
        if !links_root.exists() {
            return Ok(Vec::new());
        }
        let read_dir = std::fs::read_dir(&links_root).map_err(|e| {
            LpmError::Store(format!(
                "failed to enumerate virtual-store links root at {}: {e}",
                links_root.display()
            ))
        })?;
        let mut out = Vec::new();
        for entry in read_dir {
            let Ok(entry) = entry else { continue };
            if super::fs_util::is_staging_dir_name(&entry.file_name()) {
                continue;
            }
            let link_dir = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if dir_entry_is_symlink_or_junction(&entry, &file_type) {
                out.push((
                    link_dir,
                    Err(LpmError::Store(
                        "virtual-store link entry is a symlink (store writer never creates symlinks at links/<entry>; refusing to follow into an outside-store path)".to_string(),
                    )),
                ));
                continue;
            }
            if !file_type.is_dir() {
                continue;
            }
            let result = LinkMeta::read_from(&link_dir);
            out.push((link_dir, result));
        }
        Ok(out)
    }

    /// Find the package directory for `(name, version)` by walking the
    /// link entries. Returns the absolute path to
    /// `links/<key>/node_modules/<name>/` of the first matching entry,
    /// or `Ok(None)` if no link entry has this `(name, version)`.
    ///
    /// **Match shape.** A link entry matches when its sidecar's name
    /// and version exactly equal the caller's. Two distinct sources
    /// can share `(name, version)` and produce different graph keys;
    /// this lookup picks the first match in directory-iteration order,
    /// which is non-deterministic on its own but acceptable for
    /// `rebuild`'s lifecycle-script path. A full
    /// `(name, version, wrapper_id)` lookup is the proper fix once
    /// `wrapper_id` is threaded through dep edges and persisted in
    /// the lockfile.
    pub fn find_link_package_dir(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Option<PathBuf>, LpmError> {
        for (link_dir, meta) in self.iter_link_entries()? {
            // A linked directory's entry holds no package of its own.
            if meta.linked_directory {
                continue;
            }
            if meta.name == name && meta.version == version {
                return Ok(Some(link_dir.join(LINK_NODE_MODULES).join(name)));
            }
        }
        Ok(None)
    }

    /// Return the current content digest for a populated link entry.
    pub fn link_entry_content_integrity(&self, key: &GraphKey) -> Result<String, LpmError> {
        self.link_entry_content_integrity_with_policy(key, self.object_integrity_policy)
    }

    /// What became of the package files a link entry was given: its object's,
    /// or the ones `lpm patch` left. `None` for an entry whose files are meant
    /// to change: one an install script built in, and a local folder's.
    pub fn link_entry_files(
        &self,
        link_dir: &Path,
        name: &str,
        source_sri: &str,
    ) -> Result<Option<LinkEntryFiles>, LpmError> {
        let kept_or_changed = |kept| {
            if kept {
                LinkEntryFiles::Kept
            } else {
                LinkEntryFiles::Changed
            }
        };
        let package_dir = link_dir.join(LINK_NODE_MODULES).join(name);
        let object_dir = self.paths.object_dir(source_sri)?;
        let built = package_dir.join(LINK_BUILD_MARKER);
        if built.symlink_metadata().is_ok() || has_local_source_sentinel(&object_dir) {
            return Ok(None);
        }
        let snapshot = read_link_tree_snapshot(link_dir);
        let self_adopted_record = if !super::integrity::is_real_directory(&object_dir) {
            read_object_record(&object_dir).filter(|record| {
                record.source_sri == source_sri
                    && resolve_adopted_link_pkg_dir(self.paths.root(), record).as_deref()
                        == Some(package_dir.as_path())
            })
        } else {
            None
        };
        if let Some(record) = self_adopted_record {
            // For a self-adopted link entry (`objects/<sri>` moved directly into
            // `links/<key>/node_modules/<pkg>`), never trust the link's own
            // `.lpm-tree-snapshot.json` alone — an attacker who swaps
            // `links/<key>/node_modules` can forge that file too. Verify
            // against the external `ObjectRecord.tree_snapshot` under
            // `objects/.lpm-object-meta/`.
            if record.tree_snapshot.metadata_basis == MetadataBasis::StructuralWindow {
                let valid = verify_structural_window_record(
                    &package_dir,
                    &record,
                    self.object_integrity_policy,
                    false,
                )?;
                return Ok(Some(kept_or_changed(valid)));
            }
            let actual_meta = compute_tree_metadata_integrities(&package_dir)?;
            if actual_meta.metadata == record.tree_snapshot.metadata_integrity
                || (trust_restored_store_enabled(self.object_integrity_policy)
                    && record.tree_snapshot.metadata_integrity_no_ctime.as_deref()
                        == Some(actual_meta.metadata_no_ctime.as_str()))
                || super::tree_hash::compute_tree_metadata_integrity_ignoring_os_junk(&package_dir)?
                    == record.tree_snapshot.metadata_integrity
            {
                return Ok(Some(LinkEntryFiles::Kept));
            }
            let has_tree_baseline = record.tree_snapshot.content_integrity
                != source_object_integrity(&record.source_sri);
            if has_tree_baseline {
                let actual_tree = compute_object_tree_integrities_for_schema(
                    &package_dir,
                    record.tree_snapshot.content_schema(),
                )?;
                return Ok(Some(kept_or_changed(
                    actual_tree.content == record.tree_snapshot.content_integrity,
                )));
            }
            return Ok(Some(LinkEntryFiles::Changed));
        }
        if let Some(snapshot) = &snapshot {
            // Any change to a file or folder shows in their metadata, which
            // costs far less to read than what they hold.
            let unchanged = match snapshot.metadata_basis {
                MetadataBasis::Strict => {
                    compute_tree_metadata_integrity(&package_dir)? == snapshot.metadata_integrity
                }
                MetadataBasis::ClonePreserved => clone_preserved_link_reuse(
                    link_dir,
                    &package_dir,
                    snapshot,
                    false,
                    false,
                    self.clone_trust(),
                    read_shallow_package_guard_with_pkg_json_meta(&package_dir, None),
                    None,
                )?
                .is_some(),
                MetadataBasis::StructuralWindow => false,
            };
            // The snapshot of another object says nothing about these files.
            let is_of_object = || {
                snapshot.content_integrity == source_object_integrity(source_sri)
                    || read_object_integrity(&object_dir)
                        .is_ok_and(|integrity| integrity == snapshot.content_integrity)
            };
            if unchanged && (snapshot.layout_content_integrity.is_some() || is_of_object()) {
                return Ok(Some(LinkEntryFiles::Kept));
            }
            if let Some(patched) = &snapshot.layout_content_integrity {
                let actual = compute_object_tree_integrities_for_schema(
                    &package_dir,
                    snapshot.content_schema(),
                )?;
                return Ok(Some(kept_or_changed(actual.content == *patched)));
            }
        }
        if !object_dir.exists() {
            if let Some(record) = read_object_record(&object_dir)
                && record.source_sri == source_sri
                && let Some(adopted_dir) = resolve_adopted_link_pkg_dir(self.paths.root(), &record)
            {
                if adopted_dir == package_dir {
                    // Self-adopted link entry whose snapshot check above did not
                    // pass: check against `ObjectRecord.tree_snapshot` instead
                    // of comparing the directory to itself.
                    if record.tree_snapshot.metadata_basis == MetadataBasis::StructuralWindow {
                        let valid = verify_structural_window_record(
                            &package_dir,
                            &record,
                            self.object_integrity_policy,
                            false,
                        )?;
                        return Ok(Some(kept_or_changed(valid)));
                    }
                    let actual_meta = compute_tree_metadata_integrity(&package_dir)?;
                    if actual_meta == record.tree_snapshot.metadata_integrity {
                        return Ok(Some(LinkEntryFiles::Kept));
                    }
                    let has_tree_baseline = record.tree_snapshot.content_integrity
                        != source_object_integrity(&record.source_sri);
                    if has_tree_baseline {
                        let actual_tree = compute_object_tree_integrities_for_schema(
                            &package_dir,
                            record.tree_snapshot.content_schema(),
                        )?;
                        return Ok(Some(kept_or_changed(
                            actual_tree.content == record.tree_snapshot.content_integrity,
                        )));
                    }
                    return Ok(Some(LinkEntryFiles::Changed));
                }
                return Ok(Some(kept_or_changed(holds_files_of(
                    &package_dir,
                    &adopted_dir,
                    false,
                )?)));
            }
            return Ok(Some(LinkEntryFiles::Changed));
        }
        Ok(Some(kept_or_changed(holds_files_of(
            &package_dir,
            &object_dir,
            true,
        )?)))
    }

    /// Enumerate every non-hidden entry under `objects/` without filtering out
    /// incomplete objects or unexpected symlinks, so `store verify --deep`
    /// detects tampered or partially deleted object directories.
    pub fn iter_all_object_entries_for_verify(&self) -> Result<Vec<(PathBuf, String)>, LpmError> {
        let objects_root = self.paths.objects_root();
        let read_dir = match std::fs::read_dir(&objects_root) {
            Ok(rd) => rd,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut entries = Vec::new();
        for entry in read_dir {
            let entry = entry?;
            let name = entry.file_name();
            if super::fs_util::is_staging_dir_name(&name) {
                continue;
            }
            let segment = name.to_string_lossy().to_string();
            if segment.starts_with('.') {
                continue;
            }
            entries.push((entry.path(), segment));
        }
        Ok(entries)
    }

    /// Enumerate every non-temp `.json` metadata record in
    /// `objects/.lpm-object-meta/` whose canonical `objects/<segment>` path is
    /// absent, keeping corrupt/unreadable records, records with mismatched
    /// `source_sri`, and records declaring `adopted_link_pkg_dir`, while
    /// ignoring unpublished non-adopted orphan records left before publish.
    pub fn all_adopted_object_record_segments_for_verify(&self) -> Result<Vec<String>, LpmError> {
        let objects_root = self.paths.objects_root();
        let metadata_root = objects_root.join(super::integrity::OBJECT_METADATA_DIR);
        let entries = match std::fs::read_dir(&metadata_root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut segments = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with(super::object_record::VERIFIED_FOR_SIDECAR_EXTENSION) {
                continue;
            }
            let Some(segment) = name_str.strip_suffix(".json") else {
                continue;
            };
            if lpm_common::atomic_write::is_atomic_temp_name(name_str) {
                continue;
            }
            let object_dir = objects_root.join(segment);
            if object_dir.exists() {
                continue;
            }
            // A valid, non-adopted record whose source_sri matches this segment
            // is GC garbage from an interrupted publish before rename.
            if let Some(record) = read_object_record(&object_dir)
                && record.adopted_link_pkg_dir.is_none()
                && self.paths.relative_object_path(&record.source_sri).ok()
                    == Some(format!("objects/{segment}"))
            {
                continue;
            }
            segments.push(segment.to_owned());
        }
        Ok(segments)
    }

    /// Fast structural verification of one extracted v2 object directory:
    /// requires a real non-symlink directory, a nonempty regular `package.json`,
    /// complete integrity markers / `ObjectRecord`, and a `source_sri` matching
    /// `objects/<segment>` via `lpm-store`'s SRI path helpers.
    pub fn verify_object_dir_fast(
        &self,
        object_dir: &Path,
        segment: &str,
    ) -> Result<Option<String>, LpmError> {
        let metadata = match object_dir.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                return Ok(Some(format!(
                    "objects/{segment} — unreadable object directory: {error}"
                )));
            }
        };
        if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
            return Ok(Some(format!(
                "objects/{segment} — expected a real directory"
            )));
        }
        let pkg_json = object_dir.join("package.json");
        match std::fs::symlink_metadata(&pkg_json) {
            Ok(meta)
                if meta.is_file()
                    && !lpm_common::is_symlink_or_junction(&meta)
                    && meta.len() > 0 => {}
            Ok(_) => {
                return Ok(Some(format!(
                    "objects/{segment} — package.json must be a nonempty regular file"
                )));
            }
            Err(_) => {
                return Ok(Some(format!(
                    "objects/{segment} — incomplete object directory (missing package.json)"
                )));
            }
        }
        if !is_complete_object_dir(object_dir) {
            return Ok(Some(format!(
                "objects/{segment} — incomplete object directory (missing object metadata record or integrity markers)"
            )));
        }
        if has_object_record(object_dir) {
            let Some(record) = read_object_record(object_dir) else {
                return Ok(Some(format!(
                    "objects/{segment} — unreadable or malformed object metadata record"
                )));
            };
            if self.paths.relative_object_path(&record.source_sri).ok()
                != Some(format!("objects/{segment}"))
            {
                return Ok(Some(format!(
                    "objects/{segment} — object metadata record source_sri does not match directory segment"
                )));
            }
            return Ok(None);
        }
        let Some(sri) = crate::read_recorded_source_integrity(object_dir) else {
            return Ok(Some(format!(
                "objects/{segment} — missing or unreadable source integrity marker"
            )));
        };
        if self.paths.relative_object_path(&sri).ok() != Some(format!("objects/{segment}")) {
            return Ok(Some(format!(
                "objects/{segment} — recorded source integrity does not match directory segment"
            )));
        }
        Ok(None)
    }

    /// Fast structural verification of one adopted v2 object record.
    pub fn verify_adopted_object_fast(&self, segment: &str) -> Result<Option<String>, LpmError> {
        let object_dir = self.paths.objects_root().join(segment);
        let Some(record) = read_object_record(&object_dir) else {
            return Ok(Some(format!(
                "objects/{segment} — unreadable or malformed adopted object record"
            )));
        };
        if self.paths.relative_object_path(&record.source_sri).ok()
            != Some(format!("objects/{segment}"))
        {
            return Ok(Some(format!(
                "objects/{segment} — adopted object record source_sri does not match directory segment"
            )));
        }
        let Some(pkg_dir) = resolve_adopted_link_pkg_dir(self.paths.root(), &record) else {
            return Ok(Some(format!(
                "objects/{segment} — adopted link entry is missing or invalid"
            )));
        };
        let pkg_json = pkg_dir.join("package.json");
        match std::fs::symlink_metadata(&pkg_json) {
            Ok(meta)
                if meta.is_file()
                    && !lpm_common::is_symlink_or_junction(&meta)
                    && meta.len() > 0 =>
            {
                Ok(None)
            }
            _ => Ok(Some(format!(
                "objects/{segment} — adopted link package.json must be a nonempty regular file"
            ))),
        }
    }

    /// Deep-verify one extracted v2 object directory against its recorded
    /// `ObjectRecord` or legacy `.lpm-tree-snapshot.json`.
    pub fn verify_object_dir_deep(
        &self,
        object_dir: &Path,
        segment: &str,
    ) -> Result<V2ObjectVerifyOutcome, LpmError> {
        let metadata = match object_dir.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — unreadable object directory: {error}"
                )));
            }
        };
        if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — expected a real directory"
            )));
        }
        if !is_complete_object_dir(object_dir) {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — incomplete object directory (missing package.json or integrity markers)"
            )));
        }

        if has_object_record(object_dir) {
            let Some(record) = read_object_record(object_dir) else {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — unreadable or malformed object metadata record"
                )));
            };
            if self.paths.relative_object_path(&record.source_sri).ok()
                != Some(format!("objects/{segment}"))
            {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — object metadata record source_sri does not match directory segment"
                )));
            }
            return self.verify_object_tree_against_snapshot(
                object_dir,
                segment,
                &record.tree_snapshot,
                Some(record.source_sri.as_str()),
                record.readonly_files,
                record.tree_content_digest.as_deref(),
            );
        }

        if let Some(snapshot) = read_tree_snapshot(object_dir) {
            let source_sri = crate::read_recorded_source_integrity(object_dir);
            if let Some(sri) = source_sri.as_deref()
                && self.paths.relative_object_path(sri).ok() != Some(format!("objects/{segment}"))
            {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — recorded source integrity does not match directory segment"
                )));
            }
            return self.verify_object_tree_against_snapshot(
                object_dir,
                segment,
                &snapshot,
                source_sri.as_deref(),
                false,
                None,
            );
        }

        Ok(V2ObjectVerifyOutcome::corrupted(format!(
            "objects/{segment} — missing object metadata record and tree snapshot"
        )))
    }

    /// Deep-verify one adopted v2 object record (whose tree was moved directly
    /// into a link entry on non-reflink filesystems).
    pub fn verify_adopted_object_deep(
        &self,
        segment: &str,
    ) -> Result<V2ObjectVerifyOutcome, LpmError> {
        let object_dir = self.paths.objects_root().join(segment);
        let Some(record) = read_object_record(&object_dir) else {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — unreadable or malformed adopted object record"
            )));
        };
        if self.paths.relative_object_path(&record.source_sri).ok()
            != Some(format!("objects/{segment}"))
        {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — adopted object record source_sri does not match directory segment"
            )));
        }
        let Some(pkg_dir) = resolve_adopted_link_pkg_dir(self.paths.root(), &record) else {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — adopted link entry is missing or invalid"
            )));
        };
        self.verify_object_tree_against_snapshot(
            &pkg_dir,
            segment,
            &record.tree_snapshot,
            Some(record.source_sri.as_str()),
            record.readonly_files,
            record.tree_content_digest.as_deref(),
        )
    }

    fn verify_object_tree_against_snapshot(
        &self,
        tree_dir: &Path,
        segment: &str,
        snapshot: &TreeSnapshot,
        source_sri: Option<&str>,
        record_readonly_files: bool,
        tree_content_digest: Option<&str>,
    ) -> Result<V2ObjectVerifyOutcome, LpmError> {
        let has_tree_content_baseline =
            source_sri.is_none_or(|sri| snapshot.content_integrity != source_object_integrity(sri));
        if has_tree_content_baseline {
            let actual =
                compute_object_tree_integrities_for_schema(tree_dir, snapshot.content_schema())?;
            if actual.content != snapshot.content_integrity {
                return Ok(V2ObjectVerifyOutcome {
                    content_rehashed: true,
                    metadata_compared: false,
                    issue: Some(format!(
                        "objects/{segment} — object file contents differ from recorded tree digest"
                    )),
                });
            }
            return Ok(V2ObjectVerifyOutcome::ok(true));
        }

        if let Some(expected_blake3) = tree_content_digest {
            let actual = match super::tree_hash::compute_object_tree_blake3_content_digest(
                tree_dir,
                false,
                record_readonly_files,
            ) {
                Ok((digest, _, _)) if digest == expected_blake3 => {
                    return Ok(V2ObjectVerifyOutcome::ok(true));
                }
                Ok(_) => super::tree_hash::compute_object_tree_blake3_content_digest(
                    tree_dir,
                    true,
                    record_readonly_files,
                ),
                Err(error) => {
                    return Ok(V2ObjectVerifyOutcome {
                        content_rehashed: true,
                        metadata_compared: false,
                        issue: Some(format!("objects/{segment} — {error}")),
                    });
                }
            };
            return match actual {
                Ok((digest, _, _)) if digest == expected_blake3 => {
                    Ok(V2ObjectVerifyOutcome::ok(true))
                }
                Ok(_) => Ok(V2ObjectVerifyOutcome {
                    content_rehashed: true,
                    metadata_compared: false,
                    issue: Some(format!(
                        "objects/{segment} — object file contents differ from recorded tree digest"
                    )),
                }),
                Err(error) => Ok(V2ObjectVerifyOutcome {
                    content_rehashed: true,
                    metadata_compared: false,
                    issue: Some(format!("objects/{segment} — {error}")),
                }),
            };
        }

        if snapshot.metadata_basis == MetadataBasis::StructuralWindow {
            let Some((window_start, window_end)) = snapshot
                .extracted_after_nanos
                .zip(snapshot.snapshot_captured_at_nanos)
                .filter(|(start, end)| start <= end)
            else {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — invalid structural window snapshot metadata"
                )));
            };
            let allow_restored_ctime = trust_restored_store_enabled(self.object_integrity_policy);
            let linux_readonly_hardlink_ctime_ok =
                cfg!(target_os = "linux") && record_readonly_files;
            let matches = super::tree_hash::verify_tree_structural_window(
                tree_dir,
                &snapshot.metadata_integrity,
                record_readonly_files,
                window_start,
                window_end,
                allow_restored_ctime,
                linux_readonly_hardlink_ctime_ok,
                false,
            )? || super::tree_hash::verify_tree_structural_window(
                tree_dir,
                &snapshot.metadata_integrity,
                record_readonly_files,
                window_start,
                window_end,
                allow_restored_ctime,
                linux_readonly_hardlink_ctime_ok,
                true,
            )?;
            if !matches {
                return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                    "objects/{segment} — object files modified after extraction"
                )));
            }
            return Ok(V2ObjectVerifyOutcome::ok(false));
        }

        let actual_meta = compute_tree_metadata_integrities(tree_dir)?;
        let no_ctime_matches = snapshot.metadata_integrity_no_ctime.as_deref()
            == Some(actual_meta.metadata_no_ctime.as_str());
        let readonly_hardlink_ctime_ok = {
            #[cfg(target_os = "linux")]
            {
                record_readonly_files && no_ctime_matches && tree_is_readonly_object(tree_dir)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = record_readonly_files;
                false
            }
        };
        let matches = actual_meta.metadata == snapshot.metadata_integrity
            || (trust_restored_store_enabled(self.object_integrity_policy) && no_ctime_matches)
            || readonly_hardlink_ctime_ok
            || super::tree_hash::compute_tree_metadata_integrity_ignoring_os_junk(tree_dir)?
                == snapshot.metadata_integrity;
        if !matches {
            return Ok(V2ObjectVerifyOutcome::corrupted(format!(
                "objects/{segment} — object files modified after extraction"
            )));
        }
        Ok(V2ObjectVerifyOutcome::ok(false))
    }

    /// Return a metadata digest for a cached compatibility-island entry.
    pub fn compat_island_entry_metadata_integrity(
        &self,
        entry_dir: &Path,
    ) -> Result<String, LpmError> {
        let compat_root = self.paths.compat_root();
        let relative = entry_dir.strip_prefix(compat_root).map_err(|_| {
            LpmError::Store(format!(
                "compatibility island entry is outside the store cache at {}",
                entry_dir.display()
            ))
        })?;
        if relative.as_os_str().is_empty()
            || relative.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::RootDir
                )
            })
        {
            return Err(LpmError::Store(format!(
                "compatibility island entry is outside the store cache at {}",
                entry_dir.display()
            )));
        }
        let metadata = entry_dir.symlink_metadata().map_err(|error| {
            LpmError::Store(format!(
                "failed to inspect compatibility island entry at {}: {error}",
                entry_dir.display()
            ))
        })?;
        if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
            return Err(LpmError::Store(format!(
                "refusing non-directory compatibility island entry at {}",
                entry_dir.display()
            )));
        }
        compute_tree_metadata_integrity(entry_dir)
    }

    /// Compute both strict (`with_ctime`) and ctime-independent (`without_ctime`)
    /// metadata digests for a compatibility-island entry in a single walk.
    pub fn compat_island_entry_metadata_integrities(
        &self,
        entry_dir: &Path,
    ) -> Result<(String, String), LpmError> {
        let compat_root = self.paths.compat_root();
        let relative = entry_dir.strip_prefix(compat_root).map_err(|_| {
            LpmError::Store(format!(
                "compatibility island entry is outside the store cache at {}",
                entry_dir.display()
            ))
        })?;
        if relative.as_os_str().is_empty()
            || relative.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::RootDir
                )
            })
        {
            return Err(LpmError::Store(format!(
                "compatibility island entry is outside the store cache at {}",
                entry_dir.display()
            )));
        }
        let metadata = entry_dir.symlink_metadata().map_err(|error| {
            LpmError::Store(format!(
                "failed to inspect compatibility island entry at {}: {error}",
                entry_dir.display()
            ))
        })?;
        if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
            return Err(LpmError::Store(format!(
                "refusing non-directory compatibility island entry at {}",
                entry_dir.display()
            )));
        }
        let digests = compute_tree_metadata_integrities(entry_dir)?;
        Ok((digests.metadata, digests.metadata_no_ctime))
    }

    fn link_entry_content_integrity_with_policy(
        &self,
        key: &GraphKey,
        policy: ObjectIntegrityPolicy,
    ) -> Result<String, LpmError> {
        let link_dir = self.paths.link_dir(key);
        if let Some(snapshot) = read_link_tree_snapshot(&link_dir) {
            return Ok(snapshot.content_integrity);
        }
        if !is_complete_link_entry(&link_dir, key) {
            return Err(LpmError::Store(format!(
                "virtual-store link entry {} is incomplete; cannot key compatibility island",
                link_dir.display()
            )));
        }
        let package_dir = link_entry_package_dir(&link_dir, key);
        let meta = LinkMeta::read_from(&link_dir)?;
        let object_dir = self.paths.object_dir(&meta.source_sri)?;
        // The source identity is the key. Recording the tree's metadata
        // beside it here would vouch for a tree an in-place write may have
        // left partway, so only a reuse check, which compares content when
        // the snapshot is missing, writes one.
        if source_policy_uses_source_integrity(&object_dir, policy) {
            return Ok(source_object_integrity(&meta.source_sri));
        }
        let actual = compute_object_tree_integrities(&package_dir)?;
        write_link_tree_snapshot_best_effort(&link_dir, &package_dir, &actual, false);
        Ok(actual.content)
    }

    /// **v1 → v2 cache-hit translation.** When the v1 store already
    /// has the extracted bytes for a `(name, version)`
    /// at `<HOME>/.lpm/store/v1/<name>/<version>/`, populate the v2
    /// `objects/<sri>/` directly from those bytes instead of
    /// re-downloading the tarball.
    ///
    /// Idempotent: if the v2 object dir is already complete, no work
    /// happens. Otherwise the helper recursively copies every file
    /// from `v1_pkg_dir` into a tmp staging dir, then atomically
    /// renames into place — same atomicity contract as
    /// [`Self::extract_object`].
    ///
    /// **What gets copied.**
    /// - All package files at the root of `v1_pkg_dir` (e.g.,
    ///   `package.json`, `index.js`, `dist/`).
    /// - The `.integrity` sidecar after it is verified to represent the
    ///   same content identity as `sri`.
    /// - The `.lpm-security.json` cache, if present in `v1_pkg_dir`.
    ///   Security analysis is content-determined; copying the cache
    ///   skips the multi-millisecond re-analysis on warm-cache
    ///   migrations. If absent, the helper re-runs analysis to
    ///   match `extract_object`'s post-write contract.
    ///
    pub fn populate_object_from_v1(
        &self,
        v1_pkg_dir: &Path,
        sri: &str,
    ) -> Result<PathBuf, LpmError> {
        let requested_integrity = Integrity::parse(sri)?;
        let marker_path = v1_pkg_dir.join(".integrity");
        let recorded_sri =
            lpm_common::read_text_file_capped(&marker_path, INTEGRITY_MARKER_SIZE_CAP_BYTES)
                .map_err(|error| {
                    LpmError::Store(format!(
                        "v1 to virtual-store translation: failed to read {}: {error}",
                        marker_path.display()
                    ))
                })?;
        let recorded_sri = recorded_sri.trim();
        let recorded_integrity = Integrity::parse(recorded_sri).map_err(|error| {
            LpmError::Store(format!(
                "v1 to virtual-store translation: invalid integrity marker at {}: {error}",
                marker_path.display()
            ))
        })?;
        if recorded_integrity != requested_integrity {
            return Err(LpmError::IntegrityMismatch {
                subject: None,
                expected: sri.to_string(),
                actual: recorded_sri.to_string(),
            });
        }
        self.populate_object_from_existing_tree(v1_pkg_dir, sri, "v1 to virtual-store translation")
    }

    fn populate_object_from_existing_tree(
        &self,
        source_dir: &Path,
        sri: &str,
        context: &str,
    ) -> Result<PathBuf, LpmError> {
        let policy = self.object_integrity_policy;
        let object_dir = self.paths.object_dir(sri)?;
        if object_dir.exists()
            && object_dir_is_reusable_or_remove(&object_dir, context, sri, policy)?
            && !matches!(
                self.finish_file_cas_source(&object_dir, sri, false, None, policy)?,
                FileCasSourceFinish::Unusable
            )
        {
            return Ok(object_dir);
        }
        if !source_dir.is_dir() {
            return Err(LpmError::Store(format!(
                "{context}: source dir {} is not readable",
                source_dir.display()
            )));
        }
        if let Some(parent) = object_dir.parent() {
            ensure_store_tier_dir_locked(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store objects dir: {e}"))
            })?;
        }
        let tmp_dir = tmp_sibling(&object_dir);
        if tmp_dir.exists() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
        create_tmp_dir_locked(&tmp_dir).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store tmp staging dir: {e}"
            ))
        })?;

        copy_dir_recursively(source_dir, &tmp_dir).map_err(|e| {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            LpmError::Store(format!(
                "{context}: failed to copy {} → {}: {e}",
                source_dir.display(),
                tmp_dir.display()
            ))
        })?;

        // If v1 didn't ship a security cache (rare, but possible on
        // a stale or partial v1 entry), re-run analysis so the v2
        // post-write contract holds.
        if self.security_analysis_policy.is_enabled()
            && lpm_security::behavioral::read_cached_analysis(&tmp_dir, sri).is_none()
        {
            let analysis = lpm_security::behavioral::analyze_package(&tmp_dir);
            if let Err(e) =
                lpm_security::behavioral::write_cached_analysis(&tmp_dir, &analysis, sri)
            {
                tracing::warn!("{context}: failed to write .lpm-security.json: {e}");
            }
        }

        let prepared_cas = match self.prepare_file_cas_source(&tmp_dir, &object_dir, sri, false) {
            Ok(prepared) => prepared,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(error);
            }
        };

        if let Err(e) = write_object_integrity_for_policy(&tmp_dir, sri, policy) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
        if let Err(e) = std::fs::write(tmp_dir.join(".integrity"), sri) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(LpmError::Store(format!(
                "failed to write .integrity during {context}: {e}"
            )));
        }

        let (published, used_prepared) = match std::fs::rename(&tmp_dir, &object_dir) {
            Ok(()) => (object_dir, true),
            Err(error) => (
                finish_object_rename_after_collision(
                    &tmp_dir,
                    &object_dir,
                    sri,
                    context,
                    error,
                    policy,
                    None,
                )?,
                false,
            ),
        };
        if matches!(
            self.finish_file_cas_source(
                &published,
                sri,
                false,
                if used_prepared {
                    prepared_cas.as_ref()
                } else {
                    None
                },
                policy,
            )?,
            FileCasSourceFinish::Unusable
        ) {
            return Err(LpmError::Store(format!(
                "published v3 CAS source became unusable at {}",
                published.display()
            )));
        }
        Ok(published)
    }

    fn backfill_security_cache_if_enabled(&self, object_dir: &Path, sri: &str) {
        if !self.security_analysis_policy.is_enabled() {
            return;
        }
        let has_clean_root = read_object_record(object_dir)
            .is_some_and(|record| record.clean_package_root || record.no_in_tree_markers);
        if !has_clean_root
            && lpm_security::behavioral::read_cached_analysis(object_dir, sri).is_some()
        {
            return;
        }
        if !self.is_store_writable_for_sidecar_update(object_dir) {
            return;
        }
        #[cfg(unix)]
        if !dir_writable_for_current_user(object_dir, false) {
            return;
        }
        // Hold both `object_move_lock(sri)` and the cross-process `adopt-<sri>.lock`
        // across `clean_package_root` invalidation and `.lpm-security.json` backfill
        // so concurrent `force_reverify` replacements or `manifest_name` backfills
        // can never leave a mismatched security cache paired with `clean_package_root = true`.
        let _move_write_guard = self
            .object_move_lock(sri)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(_adopt_lock) = self.acquire_object_adopt_write_lock(sri) else {
            return;
        };
        if !super::integrity::is_real_directory(object_dir) {
            return;
        }
        if let Some(mut record) = read_object_record(object_dir) {
            if record.source_sri != sri {
                return;
            }
            if record.clean_package_root || record.no_in_tree_markers {
                record.clean_package_root = false;
                record.no_in_tree_markers = false;
                if replace_object_record(object_dir, &record).is_err() {
                    return;
                }
                self.record_object_meta_index_dirty(object_dir);
            }
        }
        match lpm_security::behavioral::backfill_cached_analysis(object_dir, sri) {
            Ok(true) => {
                // Writing `.lpm-security.json` into `object_dir` bumps
                // `object_dir`'s mtime; refresh `object_dir_mtime_nanos` so
                // future warm installs stay O(1) without a completeness walk.
                self.refresh_object_dir_mtime_in_record_locked(object_dir, sri);
                tracing::debug!(
                    target = %object_dir.display(),
                    "virtual store: backfilled security analysis cache for {sri}"
                );
            }
            Ok(false) => {}
            Err(error) => tracing::warn!(
                target = %object_dir.display(),
                "virtual store: failed to backfill .lpm-security.json for {sri}: {error}"
            ),
        }
    }

    fn refresh_object_dir_mtime_in_record_locked(&self, object_dir: &Path, sri: &str) {
        let Ok(meta) = std::fs::symlink_metadata(object_dir) else {
            return;
        };
        let Some(mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i128::try_from(d.as_nanos()).ok())
        else {
            return;
        };
        #[cfg(unix)]
        let (ctime_nanos, ino, nlink) = {
            use std::os::unix::fs::MetadataExt as _;
            let ctime = i128::from(meta.ctime())
                .checked_mul(1_000_000_000)
                .and_then(|s| s.checked_add(i128::from(meta.ctime_nsec())));
            (ctime, Some(meta.ino()), Some(meta.nlink()))
        };
        #[cfg(not(unix))]
        let (ctime_nanos, ino, nlink) = (None, None, None);
        if let Some(mut record) = read_object_record(object_dir)
            && record.source_sri == sri
        {
            record.object_dir_mtime_nanos = Some(mtime_nanos);
            if ctime_nanos.is_some() {
                record.object_dir_ctime_nanos = ctime_nanos;
            }
            if ino.is_some() {
                record.object_dir_ino = ino;
            }
            if nlink.is_some() {
                record.object_dir_nlink = nlink;
            }
            record.clean_package_root = false;
            record.no_in_tree_markers = false;
            if replace_object_record(object_dir, &record).is_ok() {
                self.record_object_meta_index_dirty(object_dir);
            }
        }
    }

    /// Best-effort refresh of `object_dir_mtime_nanos` (and clearing
    /// `clean_package_root`) after an out-of-band `.lpm-security.json` write
    /// such as `lpm store verify --deep --fix` so warm installs stay O(1).
    pub fn refresh_object_dir_mtime_after_security_write(&self, object_dir: &Path, sri: &str) {
        let _move_write_guard = self
            .object_move_lock(sri)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(_adopt_lock) = self.acquire_object_adopt_write_lock(sri) else {
            return;
        };
        if !super::integrity::is_real_directory(object_dir) {
            return;
        }
        self.refresh_object_dir_mtime_in_record_locked(object_dir, sri);
    }

    /// Populate `objects/<sri>/` from a live local source directory.
    ///
    /// The populated object is a real-file snapshot of the source
    /// tree. The synthetic SRI is a stable identity key rather than a
    /// content hash, so reuse requires comparing the live source with
    /// the stored tree and validating the stored tree's integrity.
    pub fn populate_object_from_local_source(
        &self,
        source_dir: &Path,
        sri: &str,
    ) -> Result<PathBuf, LpmError> {
        self.populate_local_source_object(source_dir, sri)
            .map(|population| population.object_dir)
    }

    /// [`Self::populate_object_from_local_source`], also saying which state
    /// of the folder's files the object holds.
    pub fn populate_local_source_object(
        &self,
        source_dir: &Path,
        sri: &str,
    ) -> Result<LocalSourcePopulation, LpmError> {
        let canonical_source = source_dir.canonicalize().map_err(|e| {
            LpmError::Store(format!(
                "virtual-store local-source object: failed to canonicalize {}: {e}",
                source_dir.display()
            ))
        })?;
        self.refresh_local_source_object(&canonical_source, sri)
    }

    /// The store's copy of a local folder (identified by `sri`) as it
    /// stands, without comparing it with the folder: `None` when the store
    /// holds no usable copy. Its fingerprint is that of the files it was
    /// made from.
    pub fn existing_local_source_object(
        &self,
        sri: &str,
    ) -> Result<Option<LocalSourcePopulation>, LpmError> {
        let object_dir = self.paths.object_dir(sri)?;
        let populate_lock = local_source_populate_lock(&object_dir);
        let _populate_guard = populate_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !has_local_source_sentinel(&object_dir)
            || object_integrity_or_remove(
                &object_dir,
                "before reusing a local-source snapshot as it stands",
                sri,
                ObjectIntegrityPolicy::Tree,
            )?
            .is_none()
            || matches!(
                self.finish_file_cas_source(
                    &object_dir,
                    sri,
                    true,
                    None,
                    ObjectIntegrityPolicy::Tree,
                )?,
                FileCasSourceFinish::Unusable
            )
        {
            return Ok(None);
        }
        Ok(Some(LocalSourcePopulation {
            fingerprint: stored_local_source_fingerprint(&object_dir),
            object_dir,
        }))
    }

    fn refresh_local_source_object(
        &self,
        canonical_source: &Path,
        sri: &str,
    ) -> Result<LocalSourcePopulation, LpmError> {
        let canonical_source = canonical_source.to_path_buf();
        let object_dir = self.paths.object_dir(sri)?;

        // Concurrent installs in one process (recursive workspace
        // targets) refresh the same snapshot; serialize per object so
        // one populate's replace can't swap the tree out from under a
        // sibling's populate or its identical-content comparison.
        let populate_lock = local_source_populate_lock(&object_dir);
        let _populate_guard = populate_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let source_fingerprint = compute_local_source_fingerprint(&canonical_source)?;
        let fingerprint_matches = source_fingerprint.as_ref().is_some_and(|fingerprint| {
            stored_local_source_fingerprint_matches(&object_dir, fingerprint)
        });
        let snapshot_matches =
            fingerprint_matches || local_source_snapshot_matches(&canonical_source, &object_dir)?;
        // A local-source SRI identifies a mutable path, not its bytes, so source-policy
        // verification cannot detect corruption of the stored snapshot.
        let verified_object = object_integrity_or_remove(
            &object_dir,
            "before local-source snapshot reuse or refresh",
            sri,
            ObjectIntegrityPolicy::Tree,
        )?;
        if snapshot_matches && verified_object.is_some() {
            let stable_source = fingerprint_matches
                || compute_local_source_fingerprint(&canonical_source)? == source_fingerprint;
            if stable_source {
                if !fingerprint_matches {
                    record_local_source_fingerprint(&object_dir, source_fingerprint.as_ref());
                }
                let cas_ready = !matches!(
                    self.finish_file_cas_source(
                        &object_dir,
                        sri,
                        true,
                        None,
                        ObjectIntegrityPolicy::Tree,
                    )?,
                    FileCasSourceFinish::Unusable
                );
                if cas_ready {
                    self.backfill_security_cache_if_enabled(&object_dir, sri);
                    return Ok(LocalSourcePopulation {
                        object_dir,
                        fingerprint: source_fingerprint.map(LocalSourceFingerprint::into_string),
                    });
                }
            }
        }

        if let Some(parent) = object_dir.parent() {
            ensure_store_tier_dir_locked(parent).map_err(|e| {
                LpmError::Store(format!("failed to create virtual-store objects dir: {e}"))
            })?;
        }

        let tmp_dir = tmp_sibling(&object_dir);
        for attempt in 0..2 {
            if tmp_dir.exists() {
                let _ = std::fs::remove_dir_all(&tmp_dir);
            }
            create_tmp_dir_locked(&tmp_dir).map_err(|e| {
                LpmError::Store(format!(
                    "failed to create virtual-store tmp staging dir: {e}"
                ))
            })?;

            let before_population = compute_local_source_fingerprint(&canonical_source)?;
            if let Err(e) = populate_local_source_object_into(
                &canonical_source,
                &tmp_dir,
                sri,
                self.security_analysis_policy,
            ) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }
            let after_population = compute_local_source_fingerprint(&canonical_source)?;
            if before_population != after_population {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                if attempt == 0 {
                    continue;
                }
                return Err(LpmError::Store(format!(
                    "virtual-store local-source object changed while snapshotting {}",
                    canonical_source.display()
                )));
            }

            let prepared_cas = match self.prepare_file_cas_source(&tmp_dir, &object_dir, sri, true)
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    return Err(error);
                }
            };
            if let Err(error) =
                write_object_integrity_for_policy(&tmp_dir, sri, ObjectIntegrityPolicy::Tree)
            {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(error);
            }

            replace_local_source_object(&tmp_dir, &object_dir)?;
            record_local_source_fingerprint(&object_dir, after_population.as_ref());
            if matches!(
                self.finish_file_cas_source(
                    &object_dir,
                    sri,
                    true,
                    prepared_cas.as_ref(),
                    ObjectIntegrityPolicy::Tree,
                )?,
                FileCasSourceFinish::Unusable
            ) {
                return Err(LpmError::Store(format!(
                    "fresh local-source v3 CAS snapshot became unusable at {}",
                    object_dir.display()
                )));
            }
            return Ok(LocalSourcePopulation {
                object_dir,
                fingerprint: after_population.map(LocalSourceFingerprint::into_string),
            });
        }
        Err(LpmError::Store(format!(
            "virtual-store local-source object changed repeatedly while snapshotting {}",
            canonical_source.display()
        )))
    }

    /// Iterate every object directory under `objects/` that has a
    /// readable `.integrity` marker (i.e., looks complete).
    ///
    /// Yields `(object_dir, sri_segment)` tuples in directory-iteration
    /// order. `sri_segment` is the on-disk filename (e.g.
    /// `sha512-deadbeef.../`) and matches what `LinkMeta.object_path`
    /// records as its trailing component — `lpm cache prune` uses
    /// this as the join key when computing object orphan reachability.
    ///
    /// Skips:
    /// - Non-directories at the `objects/` level.
    /// - Directories without a `.integrity` marker (incomplete
    ///   extracts, mid-write tmp dirs).
    /// - Empty `objects/` root or missing root entirely.
    pub fn iter_object_dirs(
        &self,
    ) -> Result<impl Iterator<Item = (PathBuf, String)> + '_, LpmError> {
        let objects_root = self.paths.objects_root();
        if !objects_root.exists() {
            return Ok(Box::new(std::iter::empty()) as Box<dyn Iterator<Item = (PathBuf, String)>>);
        }
        let read_dir = std::fs::read_dir(&objects_root).map_err(|e| {
            LpmError::Store(format!(
                "failed to enumerate virtual-store objects root at {}: {e}",
                objects_root.display()
            ))
        })?;
        let iter = read_dir.filter_map(|entry| {
            let entry = entry.ok()?;
            let object_dir = entry.path();
            let file_type = entry.file_type().ok()?;
            if dir_entry_is_symlink_or_junction(&entry, &file_type) {
                tracing::warn!(
                    "virtual store: refusing symlinked object entry at {} (store writer never creates symlinks here; tamper signal)",
                    object_dir.display()
                );
                return None;
            }
            if !file_type.is_dir() {
                return None;
            }
            if !is_complete_object_dir(&object_dir) {
                return None;
            }
            let segment = object_dir.file_name()?.to_string_lossy().to_string();
            Some((object_dir, segment))
        });
        Ok(Box::new(iter) as Box<dyn Iterator<Item = (PathBuf, String)>>)
    }

    /// Remove what the store keeps beside objects that are gone: their
    /// records, their metadata dirs, and temporaries an interrupted record
    /// write left. Returns the bytes freed. Call it only under the store's
    /// exclusive lock, so no publish sits between writing an object's record
    /// and renaming the object into place.
    pub fn sweep_orphan_object_metadata(&self) -> Result<u64, LpmError> {
        let objects_root = self.paths.objects_root();
        let metadata_root = objects_root.join(super::integrity::OBJECT_METADATA_DIR);
        match std::fs::symlink_metadata(&metadata_root) {
            Ok(metadata) if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) => {
            }
            Ok(_) => {
                return Err(LpmError::Store(format!(
                    "refusing redirected object metadata dir at {}",
                    metadata_root.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        }
        let mut freed = 0u64;
        for entry in std::fs::read_dir(&metadata_root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            // `None` for a temporary file a record write left behind.
            let object_name: Option<&std::ffi::OsStr> = if file_type.is_file() {
                let Some(name) = name.to_str() else {
                    continue;
                };
                if lpm_common::atomic_write::is_atomic_temp_name(name) {
                    None
                } else if let Some(object_name) =
                    name.strip_suffix(super::object_record::VERIFIED_FOR_SIDECAR_EXTENSION)
                {
                    Some(std::ffi::OsStr::new(object_name))
                } else if let Some(object_name) = name.strip_suffix(".json") {
                    Some(std::ffi::OsStr::new(object_name))
                } else {
                    continue;
                }
            } else if file_type.is_dir() {
                Some(name.as_os_str())
            } else {
                continue;
            };
            // An object that can't be inspected may still exist, so what
            // belongs to it stays.
            if let Some(object_name) = object_name {
                match std::fs::symlink_metadata(objects_root.join(object_name)) {
                    Ok(_) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if object_name
                            .to_str()
                            .is_some_and(|seg| self.is_valid_adopted_object_segment(seg))
                        {
                            continue;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            target = %path.display(),
                            "virtual store: keeping object metadata whose object can't be inspected: {error}"
                        );
                        continue;
                    }
                }
            }
            let (len, removed) = if file_type.is_dir() {
                let len = std::fs::read_dir(&path).map_or(0, |children| {
                    children
                        .filter_map(Result::ok)
                        .filter_map(|child| child.metadata().ok())
                        .map(|metadata| metadata.len())
                        .sum::<u64>()
                });
                (len, std::fs::remove_dir_all(&path))
            } else {
                let len = entry.metadata().map_or(0, |metadata| metadata.len());
                (len, std::fs::remove_file(&path))
            };
            match removed {
                Ok(()) => freed = freed.saturating_add(len),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => tracing::warn!(
                    target = %path.display(),
                    "virtual store: failed to remove orphaned object metadata: {error}"
                ),
            }
        }
        Ok(freed)
    }

    /// Enumerate complete objects without hiding inspection failures from garbage collection.
    pub fn object_dirs_for_prune(&self) -> Result<Vec<(PathBuf, String)>, LpmError> {
        let root = self.paths.objects_root();
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut output = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if lpm_common::is_symlink_or_junction(&metadata) {
                return Err(LpmError::Store(format!(
                    "refusing redirected object at {}",
                    path.display()
                )));
            }
            if !metadata.is_dir() {
                continue;
            }
            let package_json = object_marker_is_file(&path.join("package.json"))?;
            let source_sri = object_marker_is_file(&path.join(".integrity"))?;
            let in_tree_identity =
                object_marker_is_file(&path.join(super::integrity::OBJECT_INTEGRITY_FILENAME))?;
            let complete = package_json
                && if in_tree_identity {
                    source_sri
                } else {
                    object_marker_is_file(&object_record_path(&path)?)?
                };
            if complete {
                let segment = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| LpmError::Store("invalid object directory name".into()))?;
                output.push((path, segment));
            }
        }
        Ok(output)
    }

    pub fn verify_file_cas(
        &self,
        deep: bool,
    ) -> Result<Option<crate::v3::FileCasVerification>, LpmError> {
        let Some(cas) = &self.file_cas else {
            return Ok(None);
        };
        let mut verification = crate::v3::FileCasVerification::default();
        let mut expected_sources = std::collections::HashMap::new();
        for (object_dir, _) in self.iter_object_dirs()? {
            let source_sri = match lpm_common::read_text_file_capped_nofollow(
                &object_dir.join(".integrity"),
                INTEGRITY_MARKER_SIZE_CAP_BYTES,
            ) {
                Ok(source_sri) => source_sri,
                Err(error) => {
                    verification.issues.push(format!(
                        "{}: failed to read source integrity: {error}",
                        object_dir.display()
                    ));
                    continue;
                }
            };
            let source_sri = source_sri.trim().to_string();
            match cas.source_record_path(&source_sri) {
                Ok(path) => {
                    expected_sources.insert(path, (object_dir, source_sri));
                }
                Err(error) => verification.issues.push(error.to_string()),
            }
        }

        let source_files = cas.source_record_files()?;
        let _source_validation_files = cas.source_validation_files()?;
        verification.sources = source_files.len();
        let mut reachable_tree_paths = std::collections::HashSet::new();
        let mut reachable_tree_digests = std::collections::HashSet::new();
        for source_path in &source_files {
            let record = match cas.source_record_from_file(source_path) {
                Ok(record) => record,
                Err(error) => {
                    verification.issues.push(error.to_string());
                    continue;
                }
            };
            match expected_sources.remove(source_path) {
                Some((object_dir, source_sri)) => {
                    if let Err(error) = cas.source_manifest_for_verify(&object_dir, &source_sri) {
                        verification.issues.push(error.to_string());
                        continue;
                    }
                }
                None => {
                    verification.orphaned_sources = verification.orphaned_sources.saturating_add(1);
                    if let Err(error) = cas.manifest_for_source_record(&record) {
                        verification.issues.push(error.to_string());
                    }
                    continue;
                }
            }
            match cas.tree_manifest_path(&record.tree_digest) {
                Ok(path) => {
                    reachable_tree_paths.insert(path);
                    reachable_tree_digests.insert(record.tree_digest);
                }
                Err(error) => verification.issues.push(error.to_string()),
            }
        }
        for (_, (object_dir, _)) in expected_sources {
            verification.issues.push(format!(
                "missing v3 CAS source record for {}",
                object_dir.display()
            ));
        }

        let materialized_entries = cas.materialized_entry_dirs()?;
        let materialized_digests: std::collections::HashSet<String> = materialized_entries
            .iter()
            .filter_map(|entry_dir| cas.materialized_digest_from_entry(entry_dir).ok())
            .collect();

        let tree_files = cas.tree_manifest_files()?;
        verification.trees = tree_files.len();
        let mut all_tree_blobs = std::collections::HashSet::new();
        let mut reachable_blob_ids: std::collections::HashSet<crate::v3::CompactBlobKey> =
            std::collections::HashSet::new();
        let mut tree_manifests =
            std::collections::HashMap::with_capacity(materialized_digests.len());
        for tree_path in &tree_files {
            let (digest, manifest) = match cas.manifest_from_file(tree_path) {
                Ok(manifest) => manifest,
                Err(error) => {
                    verification.issues.push(error.to_string());
                    continue;
                }
            };
            if !reachable_tree_paths.contains(tree_path) {
                verification.orphaned_trees = verification.orphaned_trees.saturating_add(1);
            }
            let tree_is_reachable = reachable_tree_digests.contains(&digest);
            if materialized_digests.contains(&digest) {
                tree_manifests.insert(digest, manifest.clone());
            }
            for key in manifest
                .entries
                .iter()
                .filter_map(|entry| entry.blob.as_ref())
            {
                match cas.compact_blob_key(&key.digest, key.mode) {
                    Ok(compact) => {
                        if tree_is_reachable {
                            reachable_blob_ids.insert(compact);
                        }
                        all_tree_blobs.insert(key.clone());
                    }
                    Err(error) => verification.issues.push(error.to_string()),
                }
            }
        }

        verification.materialized = materialized_entries.len();
        for entry_dir in &materialized_entries {
            let digest = match cas.materialized_digest_from_entry(entry_dir) {
                Ok(digest) => digest,
                Err(error) => {
                    verification.orphaned_materialized =
                        verification.orphaned_materialized.saturating_add(1);
                    verification.issues.push(error.to_string());
                    continue;
                }
            };
            if !reachable_tree_digests.contains(&digest) {
                verification.orphaned_materialized =
                    verification.orphaned_materialized.saturating_add(1);
            }
            let Some(manifest) = tree_manifests.get(&digest) else {
                verification.issues.push(format!(
                    "v3 CAS materialized entry has no tree manifest at {}",
                    entry_dir.display()
                ));
                continue;
            };
            if !cas.materialized_entry_is_complete(entry_dir, &digest) {
                verification.issues.push(format!(
                    "v3 CAS materialized entry is incomplete at {}",
                    entry_dir.display()
                ));
            }
            if let Err(error) = cas.validate_materialized_entry(entry_dir, &digest, manifest) {
                verification.issues.push(error.to_string());
            }
        }

        let blob_files = cas.blob_files()?;
        verification.blobs = blob_files.len();
        let mut verified_blob_ids: std::collections::HashSet<(crate::v3::CompactBlobKey, u64)> =
            std::collections::HashSet::with_capacity(blob_files.len());
        let mut deep_checks: Vec<(&Path, crate::v3::BlobKey)> = if deep {
            Vec::with_capacity(blob_files.len())
        } else {
            Vec::new()
        };
        for blob_path in &blob_files {
            let key = match cas.blob_key_from_file(blob_path) {
                Ok(key) => key,
                Err(error) => {
                    verification.issues.push(error.to_string());
                    continue;
                }
            };
            let compact = match cas.compact_blob_key(&key.digest, key.mode) {
                Ok(compact) => compact,
                Err(error) => {
                    verification.issues.push(error.to_string());
                    continue;
                }
            };
            verified_blob_ids.insert((compact, key.size));
            if !reachable_blob_ids.contains(&compact) {
                verification.orphaned_blobs = verification.orphaned_blobs.saturating_add(1);
            }
            if deep {
                deep_checks.push((blob_path.as_path(), key));
            }
        }

        let mut hash_buffer = vec![0_u8; 64 * 1024];
        if deep && !deep_checks.is_empty() {
            const PARALLEL_DEEP_VERIFY_THRESHOLD: usize = 16;
            verification.blobs_rehashed = verification
                .blobs_rehashed
                .saturating_add(deep_checks.len());
            let workers = lpm_common::resources::effective_cpu_count().min(8);
            if deep_checks.len() >= PARALLEL_DEEP_VERIFY_THRESHOLD && workers > 1 {
                let next_index = std::sync::atomic::AtomicUsize::new(0);
                let desired_helpers = workers.min(deep_checks.len()).saturating_sub(1);
                let run_worker = || {
                    let mut local_buf = vec![0_u8; 64 * 1024];
                    let mut local_issues = Vec::new();
                    loop {
                        let idx = next_index.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((blob_path, key)) = deep_checks.get(idx) else {
                            break;
                        };
                        if let Err(error) = cas.verify_blob_at_path(blob_path, key, &mut local_buf)
                        {
                            local_issues.push(error.to_string());
                        }
                    }
                    local_issues
                };
                let deep_issues = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(desired_helpers);
                    for _ in 0..desired_helpers {
                        match std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                            Ok(handle) => handles.push(handle),
                            Err(_) => break,
                        }
                    }
                    let mut merged = run_worker();
                    for handle in handles {
                        match handle.join() {
                            Ok(issues) => merged.extend(issues),
                            Err(_) => {
                                merged.push("v3 CAS deep verification worker panicked".into());
                            }
                        }
                    }
                    merged
                });
                verification.issues.extend(deep_issues);
            } else {
                for (blob_path, key) in &deep_checks {
                    if let Err(error) = cas.verify_blob_at_path(blob_path, key, &mut hash_buffer) {
                        verification.issues.push(error.to_string());
                    }
                }
            }
        }

        for key in &all_tree_blobs {
            let compact = cas.compact_blob_key(&key.digest, key.mode)?;
            if verified_blob_ids.contains(&(compact, key.size)) {
                continue;
            }
            if let Err(error) = cas.verify_blob(key, deep, &mut hash_buffer) {
                verification.issues.push(error.to_string());
            }
        }
        verification.issues.sort_unstable();
        verification.issues.dedup();
        Ok(Some(verification))
    }

    pub fn file_cas_tree_digest(&self, source_sri: &str) -> Result<Option<String>, LpmError> {
        let Some(cas) = &self.file_cas else {
            return Ok(None);
        };
        let object_dir = self.paths.object_dir(source_sri)?;
        cas.source_tree_digest(&object_dir, source_sri).map(Some)
    }

    pub fn file_cas_prune_plan(
        &self,
        objects_to_remove: &[PathBuf],
    ) -> Result<Option<crate::v3::FileCasPrunePlan>, LpmError> {
        let Some(cas) = &self.file_cas else {
            return Ok(None);
        };
        let objects_to_remove = objects_to_remove
            .iter()
            .map(PathBuf::as_path)
            .collect::<std::collections::HashSet<_>>();
        let mut reachable_trees = std::collections::HashMap::new();
        let mut reachable_blobs: std::collections::HashSet<crate::v3::CompactBlobKey> =
            std::collections::HashSet::new();
        let mut live_source_digests = std::collections::HashSet::new();
        for (object_dir, _) in self.object_dirs_for_prune()? {
            if objects_to_remove.contains(object_dir.as_path()) {
                continue;
            }
            let source_sri = lpm_common::read_text_file_capped_nofollow(
                &object_dir.join(".integrity"),
                INTEGRITY_MARKER_SIZE_CAP_BYTES,
            )
            .map_err(|error| {
                LpmError::Store(format!(
                    "failed to read v3 source integrity at {}: {error}",
                    object_dir.display()
                ))
            })?;
            let source_sri = source_sri.trim();
            let record = cas.source_record_for_prune(&object_dir, source_sri)?;
            live_source_digests.insert(blake3::hash(source_sri.as_bytes()).to_hex().to_string());
            if let Some(allows_symlinks) = reachable_trees.get(&record.tree_digest) {
                if record.local_source != *allows_symlinks {
                    return Err(LpmError::Store(format!(
                        "v3 CAS source/tree symlink policy mismatch for {}",
                        record.source_sri
                    )));
                }
                continue;
            }
            let manifest = cas.manifest_for_prune(&record.tree_digest)?;
            if record.local_source != manifest.allows_symlinks {
                return Err(LpmError::Store(format!(
                    "invalid v3 CAS tree manifest for {}",
                    object_dir.display()
                )));
            }
            for blob in manifest.entries.into_iter().filter_map(|entry| entry.blob) {
                reachable_blobs.insert(cas.compact_blob_key(&blob.digest, blob.mode)?);
            }
            reachable_trees.insert(record.tree_digest, record.local_source);
        }

        let (trees_total, tree_files_orphaned) = cas.prune_tree_inventory(&reachable_trees)?;
        let (blobs_total, blob_files_orphaned) = cas.prune_blob_inventory(&reachable_blobs)?;
        let (_, source_record_files_orphaned) =
            cas.prune_source_record_inventory(&live_source_digests)?;
        let (_, source_validation_files_orphaned) =
            cas.prune_source_validation_inventory(&live_source_digests)?;
        let (materialized_total, materialized_entries_orphaned) =
            cas.prune_materialized_inventory(&reachable_trees)?;
        Ok(Some(crate::v3::FileCasPrunePlan {
            trees_total,
            tree_files_orphaned,
            blobs_total,
            blob_files_orphaned,
            source_record_files_orphaned,
            source_validation_files_orphaned,
            materialized_total,
            materialized_entries_orphaned,
        }))
    }

    /// Returns `true` iff `path` (after symlink resolution) lives under
    /// this store's `links/` root. Used by `lpm doctor` and `lpm
    /// rebuild` to detect a v2-shaped install — every v2 project-side
    /// `node_modules/<dep>` symlink resolves into `links/<key>/...`.
    ///
    /// `path` is canonicalized internally; callers can pass the raw
    /// symlink path and let this function dereference. Any I/O error
    /// during canonicalization (broken symlink, permission denied)
    /// returns `false` — it's a "best evidence" predicate, not a
    /// validity check.
    pub fn path_lives_in_store(&self, path: &Path) -> bool {
        let canonical = match std::fs::canonicalize(path) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let canonical_links_root = match std::fs::canonicalize(self.paths.links_root()) {
            Ok(c) => c,
            Err(_) => return false,
        };
        canonical.starts_with(canonical_links_root)
    }
}

struct PopulateObject<'a> {
    dir: &'a Path,
    materialize_dir: &'a Path,
    source_sri: &'a str,
    sidecar_relpath: &'a str,
    policy: ObjectIntegrityPolicy,
    fresh_object_integrity: Option<&'a FreshObjectIntegrity>,
    tree_digest: Option<&'a str>,
    allow_parallel_files: bool,
    local_source: bool,
    records_clone_change_times: bool,
    records_clone_guard: bool,
    records_strict_guard: bool,
    #[cfg(unix)]
    taken_copy: Option<super::link_preclone::TakenCopy>,
    direct_rename_record: Option<&'a ObjectRecord>,
    #[cfg(target_os = "linux")]
    direct_rename_exdev_latch: Option<&'a std::sync::atomic::AtomicBool>,
}

/// Pure predicate for Unix directory ownership and owner-write posture:
/// requires strict `uid == euid` (even when `euid == 0`, so root inspecting a
/// non-root user's store never creates `root:root` lock files or sidecars)
/// and owner write bit `0o200`.
#[cfg(any(unix, test))]
fn dir_owner_and_mode_writable(uid: u32, mode: u32, euid: u32) -> bool {
    uid == euid && (mode & 0o200) != 0
}

/// Returns `true` when `path` (given its already-read `symlink_metadata`) is a
/// real directory owned strictly by the current effective user (`uid == euid`)
/// with owner write bit `0o200` set. When `allow_single_user_symlink` is
/// `true`, also accepts a single-hop symlink owned by `euid` whose
/// `O_DIRECTORY | O_NOFOLLOW` target directory satisfies the same strict
/// ownership and `0o200` writability check.
#[cfg(unix)]
pub(crate) fn dir_writable_for_current_user_with_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    allow_single_user_symlink: bool,
) -> bool {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let euid = lpm_common::current_uid();
    if meta.is_dir() && !lpm_common::is_symlink_or_junction(meta) {
        return dir_owner_and_mode_writable(meta.uid(), meta.permissions().mode(), euid);
    }
    if !allow_single_user_symlink || !meta.file_type().is_symlink() {
        return false;
    }
    if meta.uid() != euid {
        return false;
    }
    let Ok(raw_target) = std::fs::read_link(path) else {
        return false;
    };
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        path.parent()
            .unwrap_or_else(|| Path::new(""))
            .join(raw_target)
    };
    let target: PathBuf = joined.components().collect();
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&target)
    else {
        return false;
    };
    file.metadata().is_ok_and(|target_meta| {
        target_meta.is_dir()
            && dir_owner_and_mode_writable(
                target_meta.uid(),
                target_meta.permissions().mode(),
                euid,
            )
    })
}

#[cfg(unix)]
pub(crate) fn dir_writable_for_current_user(path: &Path, allow_single_user_symlink: bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        dir_writable_for_current_user_with_meta(path, &meta, allow_single_user_symlink)
    })
}

/// A staged object's tree digests, and what every clone of its tree keeps
/// when extraction recorded enough to tell.
struct StagedTreeDigests {
    integrities: TreeIntegrities,
    clone_preserved: Option<ClonePreservedDigests>,
    structural_window: Option<(i128, i128)>,
    readonly_files: bool,
    clean_package_root: bool,
    root_package_json: Option<Vec<u8>>,
    has_root_binding_gyp: Option<bool>,
    has_bundled_node_modules: Option<bool>,
    tree_content_digest: Option<String>,
    expected_file_count: Option<u64>,
    expected_total_bytes: Option<u64>,
    package_json_ino: Option<u64>,
    package_json_mtime_nanos: Option<i128>,
}

struct PopulateIntoResult {
    sidecar: LinkMeta,
    object_integrity: String,
    timings: PopulateIntoTimings,
    did_direct_rename: bool,
    materialized_metadata: Option<TreeMetadataDigests>,
    has_layout_override: bool,
    has_snapshot: bool,
    snapshot_is_embedded: bool,
}

#[derive(Default)]
struct PopulateIntoTimings {
    object_integrity_ms: u128,
    materialize_ms: u128,
    snapshot_ms: u128,
    symlink_ms: u128,
    sidecar_ms: u128,
    adopted_preclone: bool,
}

impl PopulateIntoTimings {
    fn record_into(self, timings: &mut LinkEntryTimings) {
        let Self {
            object_integrity_ms,
            materialize_ms,
            snapshot_ms,
            symlink_ms,
            sidecar_ms,
            adopted_preclone,
        } = self;
        timings.object_integrity_ms = object_integrity_ms;
        timings.materialize_ms = materialize_ms;
        timings.snapshot_ms = snapshot_ms;
        timings.symlink_ms = symlink_ms;
        timings.sidecar_ms = sidecar_ms;
        timings.adopted_preclone = adopted_preclone;
    }
}

fn populate_into(
    tmp_dir: &Path,
    graph_key: &GraphKey,
    object: PopulateObject<'_>,
    deps: &[DepLink],
    platform: &Arc<LinkMetaPlatform>,
) -> Result<PopulateIntoResult, LpmError> {
    let mut timings = PopulateIntoTimings::default();
    let node_modules = tmp_dir.join(LINK_NODE_MODULES);
    std::fs::create_dir_all(&node_modules).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store link node_modules at {}: {e}",
            node_modules.display()
        ))
    })?;

    // Materialize the package itself from the verified object directory.
    // Link entries must not share hardlink inodes with objects: writes
    // through executable package bytes must never mutate the object store.
    let object_integrity_start = std::time::Instant::now();
    let object_integrity = match object.fresh_object_integrity {
        Some(digest) => Cow::Borrowed(digest.as_str()),
        None => Cow::Owned(object_integrity_for_link(
            object.dir,
            object.source_sri,
            object.policy,
        )?),
    };
    timings.object_integrity_ms = object_integrity_start.elapsed().as_millis();
    let pkg_dir = node_modules.join(graph_key.name());
    if let Some(parent) = pkg_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store link package parent at {}: {e}",
                parent.display()
            ))
        })?;
    }
    let materialize_start = std::time::Instant::now();
    let local_source = object.local_source;
    let clone_started_nanos = populate_window_start_nanos();
    let mut did_direct_rename = false;
    let direct_renamed_digests = if let Some(record) = object.direct_rename_record {
        let _span = tracing::debug_span!(
            target: "lpm_install_timeline",
            "link_materialize",
            mode = "direct_rename"
        )
        .entered();
        match rename_entry_with_retry(object.dir, &pkg_dir, &[5, 15, 50]) {
            Ok(()) => {
                did_direct_rename = true;
                Some(super::tree_hash::TreeMetadataDigests {
                    metadata: record.tree_snapshot.metadata_integrity.clone(),
                    metadata_no_ctime: record
                        .tree_snapshot
                        .metadata_integrity_no_ctime
                        .clone()
                        .unwrap_or_else(|| record.tree_snapshot.metadata_integrity.clone()),
                })
            }
            Err(error) => {
                #[cfg(target_os = "linux")]
                if error.kind() == std::io::ErrorKind::CrossesDevices
                    && let Some(latch) = object.direct_rename_exdev_latch
                {
                    latch.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let _ = error;
                None
            }
        }
    } else {
        None
    };
    #[cfg(unix)]
    let adopted = if did_direct_rename {
        None
    } else {
        object
            .taken_copy
            .and_then(|taken| taken.place(object.dir, &pkg_dir))
    };
    #[cfg(not(unix))]
    let adopted: Option<super::tree_hash::TreeMetadataDigests> = None;
    timings.adopted_preclone = adopted.is_some() || did_direct_rename;
    let materialized_metadata_integrity = match direct_renamed_digests.or(adopted) {
        Some(digests) => Some(digests),
        None => {
            // Only treat the source as warm (lower 4 KiB reflink cutoff) when
            // it was NOT extracted in this install and its directory mtime is
            // older than 5 seconds — avoiding synchronous dirty-page `FICLONE`
            // flushes on 2nd peer-context / `fetch_overlap` objects during the
            // same cold install.
            let warm_source = object.fresh_object_integrity.is_none()
                && object_dir_is_cold_aged(object.materialize_dir);
            materialize_into_with_integrity(
                object.materialize_dir,
                &pkg_dir,
                local_source,
                warm_source,
                object.allow_parallel_files,
            )?
        }
    };
    timings.materialize_ms = materialize_start.elapsed().as_millis();

    // Sibling-dep symlinks. Each lives next to the package (siblings
    // under the wrapper-level node_modules) — same shape as the
    // existing isolated linker contract. Track created `@scope` dirs once
    // per entry and, on Unix, use dirfd-relative `mkdirat`/`symlinkat`
    // inside the private unpublished `node_modules` directory.
    let symlink_start = std::time::Instant::now();
    let mut package_tree_changed = false;
    let mut ensured_scopes: std::collections::HashSet<&str> = std::collections::HashSet::new();
    #[cfg(unix)]
    let open_node_modules_fd = if !deps.is_empty() {
        open_dir_nofollow_cloexec(&node_modules).ok()
    } else {
        None
    };
    for dep in deps {
        let is_self_dep = dep.local == graph_key.name();
        package_tree_changed |= is_self_dep;
        #[cfg(unix)]
        if !is_self_dep && let Some(ref dir_fd) = open_node_modules_fd {
            create_sibling_symlink_at(dir_fd, &node_modules, dep, graph_key, &mut ensured_scopes)?;
            continue;
        }
        create_sibling_symlink(&node_modules, dep, graph_key, &mut ensured_scopes)?;
    }
    #[cfg(unix)]
    drop(open_node_modules_fd);
    timings.symlink_ms = symlink_start.elapsed().as_millis();

    let snapshot_start = std::time::Instant::now();
    let object_integrity = object_integrity.into_owned();
    let mut published_metadata: Option<TreeMetadataDigests> = None;
    let embedded_snapshot = if package_tree_changed {
        let layout_integrities = compute_object_tree_integrities(&pkg_dir)?;
        Some(build_tree_snapshot_with_layout_content(
            &object_integrity,
            &layout_integrities,
        ))
    } else {
        let mut clone_snapshot = None;
        let package_metadata = match materialized_metadata_integrity {
            Some(integrity) => Some(integrity),
            None => match object
                .records_clone_change_times
                .then(|| {
                    clone_preserved_for_link(
                        object.dir,
                        object.policy,
                        local_source,
                        object.fresh_object_integrity,
                    )
                })
                .flatten()
            {
                Some(preserved) => {
                    if let Some(snap) = build_clone_preserved_link_snapshot(
                        &pkg_dir,
                        &object_integrity,
                        &preserved,
                        clone_started_nanos,
                        object.records_clone_guard,
                    ) {
                        clone_snapshot = Some(snap);
                        None
                    } else {
                        Some(compute_tree_metadata_integrities(&pkg_dir)?)
                    }
                }
                _ => Some(compute_tree_metadata_integrities(&pkg_dir)?),
            },
        };
        if let Some(package_metadata) = package_metadata {
            published_metadata = Some(package_metadata.clone());
            // On volumes with fine-grained unforgeable ctimes (Linux 6.13+
            // FS_MGTIME or APFS), record the population window start for
            // tarball-backed registry objects so first reuse can trust the
            // shallow guard immediately without waiting 2s or re-walking.
            let populated_after_nanos = (object.records_clone_change_times
                && object.records_clone_guard
                && !local_source
                && object.policy == ObjectIntegrityPolicy::Source
                && (did_direct_rename || super::object_record::has_object_record(object.dir)))
            .then_some(clone_started_nanos);
            Some(build_link_tree_snapshot_with_fine_ctime(
                &pkg_dir,
                &TreeIntegrities {
                    content: object_integrity.clone(),
                    metadata: package_metadata.metadata,
                    metadata_no_ctime: package_metadata.metadata_no_ctime,
                    stats: ObjectTreeStats::default(),
                    content_schema: TreeContentSchema::SequentialV1,
                },
                object.records_strict_guard,
                populated_after_nanos,
                did_direct_rename,
            ))
        } else {
            clone_snapshot
        }
    };
    timings.snapshot_ms = snapshot_start.elapsed().as_millis();

    // Stage the sidecar (with the embedded tree snapshot) BEFORE the rename so
    // the published entry is never observable without its metadata and only a
    // single JSON file is created per link entry.
    let mut deps_meta: Vec<LinkMetaDep> = Vec::with_capacity(deps.len());
    for dep in deps {
        deps_meta.push(dep.clone().into_meta_dep());
    }
    let has_layout_override = package_tree_changed
        || embedded_snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.layout_content_integrity.is_some());
    let has_snapshot = embedded_snapshot.is_some();
    let mut sidecar = LinkMeta::new(
        graph_key,
        object.source_sri,
        object.sidecar_relpath,
        deps_meta,
        Arc::clone(platform),
    )
    .with_tree_digest(object.tree_digest.map(str::to_owned))
    .with_tree_snapshot(embedded_snapshot);
    // `tmp_dir` is the unpublished staging dir; the outer rename in
    // `populate_link_entry` is the visibility boundary, so we can skip the
    // tmp+rename dance and write the sidecar straight in. See
    // [`LinkMeta::write_to_with_snapshot_fallback`] for the atomicity & size
    // cap contract.
    let sidecar_start = std::time::Instant::now();
    let snapshot_is_embedded = sidecar.write_to_with_snapshot_fallback(tmp_dir, true)?;
    timings.sidecar_ms = sidecar_start.elapsed().as_millis();

    Ok(PopulateIntoResult {
        sidecar,
        object_integrity,
        timings,
        did_direct_rename,
        materialized_metadata: published_metadata,
        has_layout_override,
        has_snapshot,
        snapshot_is_embedded,
    })
}

/// Check a link whose snapshot holds the clone-preserved digests of the
/// object it was cloned from by walking it, when the guard read right after
/// the clone doesn't settle it: the root no longer matches that guard, or
/// the install doesn't trust clone guards at all (see
/// [`distrust_clone_guards`]). The clone is unchanged while its entries still
/// match the digests and every entry, the package directory included, keeps
/// a change time from the clone's window. A tree staged before the clone and
/// moved in later carries earlier change times; an edit afterwards, later
/// ones. A changed package root or a clock set back since the clone rules
/// the clone out before any walk. Once the package's shallow guard is past
/// the racily clean window, an unchanged clone's snapshot is rewritten from
/// this walk as a strict one, so later checks can rely on that guard.
#[allow(clippy::too_many_arguments)]
fn clone_preserved_link_reuse(
    dir: &Path,
    package_dir: &Path,
    snapshot: &super::integrity::TreeSnapshot,
    trust_restored: bool,
    allow_snapshot_writes: bool,
    clone_trust: CloneTrust,
    observed_guard: Option<super::integrity::ShallowPackageGuard>,
    sidecar_mtime: Option<std::time::SystemTime>,
) -> Result<Option<LinkEntryReuseHit>, LpmError> {
    let in_clone_window = |change_time: i128| {
        matches!(
            (snapshot.cloned_after_nanos, snapshot.snapshot_captured_at_nanos),
            (Some(cloned_after), Some(cloned_at))
                if cloned_after <= change_time && change_time < cloned_at
        )
    };
    let observed_at = observed_guard
        .and_then(|guard| guard.captured_at_nanos)
        .unwrap_or_else(super::integrity::now_nanos);
    // On a volume with coarser change times, a change in the clone's last
    // tick could keep every time inside the window.
    let root_from_clone = clone_trust.volume
        && snapshot
            .snapshot_captured_at_nanos
            .is_some_and(|cloned_at| cloned_at <= observed_at)
        && package_dir_change_time(package_dir, observed_guard).is_some_and(in_clone_window)
        && observed_guard
            .and_then(|guard| guard.package_json_ctime_nanos)
            .is_none_or(in_clone_window);
    if !root_from_clone && !trust_restored {
        return Ok(None);
    }
    // The strict digest only matters for a rewrite, and the whole-second one
    // only for a restored store, so the usual check hashes one digest.
    let heal_guard = observed_guard
        .filter(|guard| root_from_clone && clone_trust.non_racy_guard && guard.is_non_racy());
    let check = compute_tree_clone_check(package_dir, heal_guard.is_some(), trust_restored)?;
    let unchanged_since_clone = root_from_clone
        && check.clone == snapshot.metadata_integrity
        && (check.min_change_time_nanos > check.max_change_time_nanos
            || (in_clone_window(check.min_change_time_nanos)
                && in_clone_window(check.max_change_time_nanos)));
    if unchanged_since_clone {
        let (Some(strict), Some(guard)) = (check.strict, heal_guard) else {
            // A process that doesn't trust clone guards leaves none behind
            // that another could trust: its project's own scripts may edit
            // the clone after this walk. A link whose guard can't be dropped
            // is replaced instead.
            if !clone_trust.guard && snapshot.shallow_guard().is_some() {
                if !allow_snapshot_writes {
                    return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
                        sidecar_mtime,
                        Some(DeferredLinkSnapshotHeal::DropGuard {
                            snapshot: Box::new(snapshot.clone()),
                        }),
                    )));
                }
                if let Err(error) = drop_link_snapshot_guard(dir, snapshot) {
                    tracing::debug!(
                        target = %dir.display(),
                        "virtual store: replacing a clone whose guard can't be dropped: {error}"
                    );
                    return Ok(None);
                }
            }
            return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
        };
        // Only a store restored under `LPM_TRUST_RESTORED_STORE` reads a
        // ctime-free digest, so only such a run hashes one into the healed
        // snapshot; elsewhere it would add a third digest to the first warm
        // install, and a snapshot may lack it.
        if allow_snapshot_writes {
            refresh_link_snapshot_shallow_guard_with_guard_best_effort(
                dir,
                snapshot,
                &strict,
                check.strict_no_ctime.as_deref(),
                guard,
            );
            return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
        }
        return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
            sidecar_mtime,
            Some(DeferredLinkSnapshotHeal::ShallowGuard {
                snapshot: Box::new(snapshot.clone()),
                expected_metadata: strict,
                expected_no_ctime: check.strict_no_ctime,
                observed_guard: guard,
            }),
        )));
    }
    // A restored archive resets every change time. Trust it only as far as
    // `LPM_TRUST_RESTORED_STORE` asks, and keep the snapshot as it is.
    if trust_restored
        && check.restored.is_some()
        && snapshot.metadata_integrity_no_ctime == check.restored
    {
        return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
            sidecar_mtime,
            false,
        )));
    }
    Ok(None)
}

fn package_dir_change_time(
    package_dir: &Path,
    observed_guard: Option<super::integrity::ShallowPackageGuard>,
) -> Option<i128> {
    if let Some(change_time) = observed_guard.and_then(|guard| guard.package_dir_ctime_nanos) {
        return Some(change_time);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::symlink_metadata(package_dir).ok()?;
        Some(i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let _ = package_dir;
        None
    }
}

/// The [`ClonePreservedDigests`] a link cloned from `object_dir` can take in
/// place of walking the clone: only under Source policy, since Tree policy
/// checks links against their own strict metadata, and never for a
/// local-source object, which keeps Tree integrity.
fn clone_preserved_for_link<'a>(
    object_dir: &Path,
    policy: ObjectIntegrityPolicy,
    local_source: bool,
    fresh: Option<&'a FreshObjectIntegrity>,
) -> Option<Cow<'a, ClonePreservedDigests>> {
    if policy != ObjectIntegrityPolicy::Source || local_source {
        return None;
    }
    match fresh {
        Some(fresh) => fresh.clone_preserved().map(Cow::Borrowed),
        None => read_object_tree_snapshot(object_dir)
            .and_then(|snapshot| snapshot.clone_preserved)
            .map(Cow::Owned),
    }
}

#[cfg(unix)]
struct OwnedDirFd(std::os::fd::OwnedFd);

#[cfg(unix)]
fn open_dir_nofollow_cloexec(path: &Path) -> std::io::Result<OwnedDirFd> {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `c_path` is NUL-terminated and valid for the duration of the syscall.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened owned file descriptor.
    Ok(OwnedDirFd(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }))
}

#[cfg(unix)]
fn create_sibling_symlink_at<'a>(
    dir_fd: &OwnedDirFd,
    node_modules: &Path,
    dep: &'a DepLink,
    self_key: &GraphKey,
    ensured_scopes: &mut std::collections::HashSet<&'a str>,
) -> Result<(), LpmError> {
    use std::os::fd::AsRawFd as _;
    if let Err(why) = validate_name_for_path_join(&dep.local) {
        return Err(LpmError::Store(format!(
            "unsafe dependency local name {:?} in virtual-store link entry for {}: {why}",
            dep.local,
            self_key.dir_name()
        )));
    }
    let raw_fd = dir_fd.0.as_raw_fd();
    if let Some((scope, _)) = dep.local.split_once('/')
        && ensured_scopes.insert(scope)
    {
        let c_scope = std::ffi::CString::new(scope.as_bytes()).map_err(|_| {
            LpmError::Store(format!(
                "unsafe dependency scope {:?} in virtual-store link entry for {}",
                scope,
                self_key.dir_name()
            ))
        })?;
        // SAFETY: `raw_fd` is an open directory FD for private `tmp_dir/node_modules`,
        // and `c_scope` is a valid NUL-terminated single path component.
        let rc = unsafe { libc::mkdirat(raw_fd, c_scope.as_ptr(), 0o755) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(LpmError::Store(format!(
                    "failed to create virtual-store sibling scope directory at {}: {err}",
                    node_modules.join(scope).display()
                )));
            }
            ensure_real_dir_or_create(&node_modules.join(scope), "sibling")?;
        }
    }
    let ascents = depth_of_local(&dep.local) + 2;
    let target_dir_name = dep.target.dir_name();
    let target_name = dep.target.name();
    let mut target = String::with_capacity(
        ascents * 3 + target_dir_name.len() + LINK_NODE_MODULES.len() + target_name.len() + 3,
    );
    for _ in 0..ascents {
        target.push_str("../");
    }
    target.push_str(target_dir_name);
    target.push('/');
    target.push_str(LINK_NODE_MODULES);
    target.push('/');
    target.push_str(target_name);

    let c_target = std::ffi::CString::new(target.as_bytes()).map_err(|_| {
        LpmError::Store(format!(
            "unsafe symlink target {:?} in virtual-store link entry for {}",
            target,
            self_key.dir_name()
        ))
    })?;
    let c_link = std::ffi::CString::new(dep.local.as_bytes()).map_err(|_| {
        LpmError::Store(format!(
            "unsafe dependency local name {:?} in virtual-store link entry for {}",
            dep.local,
            self_key.dir_name()
        ))
    })?;
    // SAFETY: `raw_fd` is open and both `c_target` and `c_link` are valid NUL-terminated strings.
    let rc = unsafe { libc::symlinkat(c_target.as_ptr(), raw_fd, c_link.as_ptr()) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(LpmError::Store(format!(
            "failed to create virtual-store sibling symlink {} → {} (self={}): {e}",
            node_modules.join(&dep.local).display(),
            target,
            self_key.dir_name()
        )));
    }
    Ok(())
}

fn create_sibling_symlink<'a>(
    node_modules: &Path,
    dep: &'a DepLink,
    self_key: &GraphKey,
    ensured_scopes: &mut std::collections::HashSet<&'a str>,
) -> Result<(), LpmError> {
    let (link_path, target) = sibling_link_paths(node_modules, dep, self_key)?;
    if dep.local == self_key.name() {
        let mut nested = node_modules.join(self_key.name());
        nested.push(LINK_NODE_MODULES);
        ensure_real_dir_or_create(&nested, "same-name dependency node_modules")?;
        ensure_sibling_parent_dir(&nested, &link_path, "same-name sibling")?;
    } else if let Some((scope, _)) = dep.local.split_once('/') {
        if ensured_scopes.insert(scope) {
            ensure_sibling_parent_dir(node_modules, &link_path, "sibling")?;
        }
    } else {
        ensure_sibling_parent_dir(node_modules, &link_path, "sibling")?;
    }
    create_dir_symlink(&target, &link_path).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store sibling symlink {} → {} (self={}): {e}",
            link_path.display(),
            target.display(),
            self_key.dir_name()
        ))
    })
}

fn sibling_link_paths(
    node_modules: &Path,
    dep: &DepLink,
    self_key: &GraphKey,
) -> Result<(PathBuf, PathBuf), LpmError> {
    if let Err(why) = validate_name_for_path_join(&dep.local) {
        return Err(LpmError::Store(format!(
            "unsafe dependency local name {:?} in virtual-store link entry for {}: {why}",
            dep.local,
            self_key.dir_name()
        )));
    }

    let (link_path, ascents) = if dep.local == self_key.name() {
        let mut link_path = node_modules.join(self_key.name());
        link_path.push(LINK_NODE_MODULES);
        link_path.push(&dep.local);
        (
            link_path,
            depth_of_local(self_key.name()) + depth_of_local(&dep.local) + 4,
        )
    } else {
        let link_path = node_modules.join(&dep.local);
        (link_path, depth_of_local(&dep.local) + 2)
    };

    let mut target = PathBuf::new();
    for _ in 0..ascents {
        target.push("..");
    }
    target.push(dep.target.dir_name());
    target.push(LINK_NODE_MODULES);
    target.push(dep.target.name());

    Ok((link_path, target))
}

fn ensure_sibling_parent_dir(base: &Path, link_path: &Path, label: &str) -> Result<(), LpmError> {
    let Some(parent) = link_path.parent() else {
        return Err(LpmError::Store(format!(
            "virtual-store {label} link path has no parent: {}",
            link_path.display()
        )));
    };
    if parent == base {
        return Ok(());
    }
    let relative = parent.strip_prefix(base).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store {label} parent {} is outside base {}: {e}",
            parent.display(),
            base.display()
        ))
    })?;
    let mut current = base.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(LpmError::Store(format!(
                "virtual-store {label} parent contains unsafe component at {}",
                parent.display()
            )));
        };
        current.push(name);
        ensure_real_dir_or_create(&current, label)?;
    }
    Ok(())
}

fn ensure_real_dir_or_create(path: &Path, label: &str) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_dir() && !lpm_common::is_symlink_or_junction(&metadata) =>
        {
            Ok(())
        }
        Ok(_) => Err(LpmError::Store(format!(
            "refusing to create virtual-store {label} through non-directory path at {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure_real_dir_or_create(path, label)
                }
                Err(error) => Err(LpmError::Store(format!(
                    "failed to create virtual-store {label} directory at {}: {error}",
                    path.display()
                ))),
            }
        }
        Err(error) => Err(LpmError::Store(format!(
            "failed to inspect virtual-store {label} directory at {}: {error}",
            path.display()
        ))),
    }
}

fn depth_of_local(local: &str) -> usize {
    // Number of `/` characters in the local name. `debug` → 0,
    // `@scope/dep` → 1.
    local.chars().filter(|c| *c == '/').count()
}

/// A v2 link entry is complete iff:
///
/// 1. The link dir itself is a directory.
/// 2. The sidecar `.lpm-link-meta.json` is present (rules out
///    crashed-before-rename leftovers — the staging code writes the
///    sidecar inside the tmp dir before the atomic rename).
/// 3. The package's own `package.json` is present at
///    `node_modules/<name>/package.json` (rules out tmp/final-dir
///    leftovers where the sidecar got staged but the package
///    materialization failed mid-write — symmetric to v1's
///    `is_complete_package_dir` check at lib.rs:883).
///
/// All three are cheap stat calls; combined they make
/// `populate_link_entry`'s short-circuit fast-path correct under
/// crash recovery.
fn is_complete_link_entry(dir: &Path, key: &GraphKey) -> bool {
    if !dir.is_dir() {
        return false;
    }
    // Reuse a single PathBuf via push/pop rather than allocating four
    // separate PathBufs (sidecar, node_modules, node_modules/<name>,
    // node_modules/<name>/package.json).
    let mut path = dir.to_path_buf();
    path.push(crate::v2::link_meta::LINK_META_FILENAME);
    if !path.is_file() {
        return false;
    }
    path.pop();
    path.push(LINK_NODE_MODULES);
    path.push(key.name());
    path.push("package.json");
    path.is_file()
}

const LINK_TOUCH_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(600);
const LINK_BUILD_MARKER: &str = ".lpm-built";

fn should_touch_sidecar(mtime: Option<std::time::SystemTime>) -> bool {
    let Some(mtime) = mtime else {
        return true;
    };
    match std::time::SystemTime::now().duration_since(mtime) {
        Ok(elapsed) => elapsed >= LINK_TOUCH_COOLDOWN,
        // Always refresh future-dated mtimes (clock skew) so prune LRU recovers.
        Err(_) => true,
    }
}

enum DeferredLinkSnapshotHeal {
    ShallowGuard {
        snapshot: Box<super::integrity::TreeSnapshot>,
        expected_metadata: String,
        expected_no_ctime: Option<String>,
        observed_guard: super::integrity::ShallowPackageGuard,
    },
    FullSnapshot {
        integrities: TreeIntegrities,
        record_guard: bool,
    },
    LayoutSnapshot {
        content_integrity: String,
        actual: TreeIntegrities,
    },
    /// Drop the guard of a clone snapshot this process can't trust, so no
    /// later install takes it without walking the clone.
    DropGuard {
        snapshot: Box<super::integrity::TreeSnapshot>,
    },
}

fn is_readonly_owned_real_dir(path: &Path, error: &std::io::Error) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
        return false;
    }
    if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // Refuse `EPERM` on a directory owned by another user while allowing
        // chmod refusal on an owned directory (such as a read-only mount or
        // immutable directory).
        error.kind() == std::io::ErrorKind::PermissionDenied
            && meta.uid() == lpm_common::current_uid()
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_WRITE_PROTECT;
        // On Windows, NEVER treat transient Defender / Explorer
        // `ERROR_ACCESS_DENIED` as a read-only filesystem (which would skip
        // build-entry lock acquisition). Only degrade on actual write-protect.
        error.raw_os_error().map(|code| code as u32) == Some(ERROR_WRITE_PROTECT)
    }
    #[cfg(not(any(unix, windows)))]
    {
        error.kind() == std::io::ErrorKind::PermissionDenied
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_deferred_link_snapshot_heal(
    dir: &Path,
    package_dir: &Path,
    key: &GraphKey,
    source_sri: &str,
    deps: &[DepLink],
    tree_digest: Option<&str>,
    heal: &DeferredLinkSnapshotHeal,
) -> Result<Option<Option<std::time::SystemTime>>, LpmError> {
    let Some((sidecar, sidecar_mtime)) = LinkMeta::read_from_with_mtime_if_present(dir)? else {
        return Ok(None);
    };
    if sidecar.graph_key_digest_hex != key.digest_hex()
        || sidecar.source_sri != source_sri
        || sidecar.tree_digest.as_deref() != tree_digest
        || !dependency_links_match(dir, key, deps, &sidecar.deps, key.is_unshared())?
    {
        return Ok(None);
    }
    match heal {
        DeferredLinkSnapshotHeal::ShallowGuard {
            snapshot,
            expected_metadata,
            expected_no_ctime,
            observed_guard,
        } => {
            // A write into the package that began after the unlocked walk
            // removed the snapshot that walk read, so the walk no longer
            // vouches for the tree: check again under the lock instead.
            if read_link_tree_snapshot(dir).as_ref() != Some(snapshot.as_ref()) {
                return Ok(None);
            }
            if read_shallow_package_guard(package_dir)
                .is_some_and(|current| current.matches_non_racy(observed_guard))
            {
                refresh_link_snapshot_shallow_guard_with_guard_best_effort(
                    dir,
                    snapshot,
                    expected_metadata,
                    expected_no_ctime.as_deref(),
                    *observed_guard,
                );
            } else {
                if compute_tree_metadata_integrity(package_dir)? != expected_metadata.as_str() {
                    return Ok(None);
                }
                refresh_link_snapshot_shallow_guard_best_effort(
                    dir,
                    package_dir,
                    snapshot,
                    expected_metadata,
                    expected_no_ctime.as_deref(),
                );
            }
        }
        DeferredLinkSnapshotHeal::DropGuard { snapshot } => {
            if read_link_tree_snapshot(dir).as_ref() != Some(snapshot.as_ref())
                || drop_link_snapshot_guard(dir, snapshot).is_err()
            {
                return Ok(None);
            }
        }
        DeferredLinkSnapshotHeal::FullSnapshot {
            integrities,
            record_guard,
        } => {
            if compute_tree_metadata_integrity(package_dir)? != integrities.metadata.as_str() {
                return Ok(None);
            }
            write_link_tree_snapshot_best_effort(dir, package_dir, integrities, *record_guard);
        }
        DeferredLinkSnapshotHeal::LayoutSnapshot {
            content_integrity,
            actual,
        } => {
            if compute_tree_metadata_integrity(package_dir)? != actual.metadata.as_str() {
                return Ok(None);
            }
            if let Err(error) =
                write_tree_snapshot_with_layout_content(dir, content_integrity, actual)
            {
                tracing::debug!(
                    target = %dir.display(),
                    "virtual store: failed to refresh link layout snapshot: {error}"
                );
            }
        }
    }
    Ok(Some(sidecar_mtime))
}

struct LinkEntryReuseHit {
    sidecar_mtime: Option<std::time::SystemTime>,
    /// Verified snapshot/guard update deferred until the shared lock is held.
    deferred_heal: Option<Box<DeferredLinkSnapshotHeal>>,
    /// False when the entry matched via a `layout_content_integrity` override.
    warm_index_eligible: bool,
}

impl LinkEntryReuseHit {
    fn clean(sidecar_mtime: Option<std::time::SystemTime>) -> Self {
        Self {
            sidecar_mtime,
            deferred_heal: None,
            warm_index_eligible: true,
        }
    }

    fn clean_with_warm_eligibility(
        sidecar_mtime: Option<std::time::SystemTime>,
        warm_index_eligible: bool,
    ) -> Self {
        Self {
            sidecar_mtime,
            deferred_heal: None,
            warm_index_eligible,
        }
    }

    fn with_deferred_heal(
        sidecar_mtime: Option<std::time::SystemTime>,
        deferred_heal: Option<DeferredLinkSnapshotHeal>,
    ) -> Self {
        Self {
            sidecar_mtime,
            deferred_heal: deferred_heal.map(Box::new),
            warm_index_eligible: true,
        }
    }

    fn with_deferred_heal_non_warm(
        sidecar_mtime: Option<std::time::SystemTime>,
        deferred_heal: Option<DeferredLinkSnapshotHeal>,
    ) -> Self {
        Self {
            sidecar_mtime,
            deferred_heal: deferred_heal.map(Box::new),
            warm_index_eligible: false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn link_entry_is_reusable(
    dir: &Path,
    key: &GraphKey,
    object_dir: &Path,
    source_sri: &str,
    deps: &[DepLink],
    verified_object_digest: Option<&VerifiedObjectIntegrity>,
    tree_digest: Option<&str>,
    policy: ObjectIntegrityPolicy,
    allow_snapshot_writes: bool,
    clone_trust: CloneTrust,
    keeps_tool_output: bool,
    require_layout_snapshot: bool,
    adopted_precheck: Option<&AdoptedPrecheck>,
) -> Result<Option<LinkEntryReuseHit>, LpmError> {
    harden_tier_of(dir, "links")?;
    let Some((sidecar, sidecar_mtime)) = LinkMeta::read_from_with_mtime_if_present(dir)? else {
        return Ok(None);
    };
    let package_dir = link_entry_package_dir(dir, key);
    let mut pkg_probe = PathBuf::with_capacity(package_dir.as_os_str().len() + 16);
    pkg_probe.push(&package_dir);
    pkg_probe.push("package.json");
    let prechecked_pkg_json_meta = match std::fs::symlink_metadata(&pkg_probe) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if !pkg_probe.is_file() {
                return Ok(None);
            }
            None
        }
        Ok(meta) if meta.is_file() => Some(meta),
        _ => return Ok(None),
    };
    if sidecar.graph_key_digest_hex != key.digest_hex()
        || sidecar.source_sri != source_sri
        || sidecar.tree_digest.as_deref() != tree_digest
        || !dependency_links_match(dir, key, deps, &sidecar.deps, keeps_tool_output)?
    {
        return Ok(None);
    }
    // The tools that write into the entry change what it holds, so its files
    // say nothing about its state. The tree policy compares them anyway.
    let trusts_files =
        keeps_tool_output && policy == ObjectIntegrityPolicy::Source && !require_layout_snapshot;
    let is_local_source = has_local_source_sentinel(object_dir);
    if trusts_files && !is_local_source {
        return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
            sidecar_mtime,
            false,
        )));
    }
    let expected = match verified_object_digest {
        Some(digest) => Cow::Borrowed(digest.as_str()),
        None => Cow::Owned(object_integrity_for_link(object_dir, source_sri, policy)?),
    };
    // A folder can change under the same key, so its copy is good for as long as
    // the folder is the one it was made from.
    if trusts_files
        && let Some(snapshot) = sidecar
            .tree_snapshot
            .as_ref()
            .cloned()
            .or_else(|| read_tree_snapshot(dir))
    {
        return Ok((snapshot.content_integrity == expected.as_ref())
            .then(|| LinkEntryReuseHit::clean_with_warm_eligibility(sidecar_mtime, false)));
    }
    let source_policy = policy == ObjectIntegrityPolicy::Source
        && verified_object_digest
            .and_then(VerifiedObjectIntegrity::uses_source_integrity)
            .unwrap_or(!is_local_source);
    pkg_probe.pop();
    pkg_probe.push(LINK_BUILD_MARKER);
    let source_shallow_eligible = source_policy && pkg_probe.symlink_metadata().is_err();
    // Fast path for `first-warm` self-adopted entries: verify that the
    // embedded or on-disk snapshot is unchanged since prevalidation and re-check
    // the live shallow guard (reusing `prechecked_pkg_json_meta` — 1 `lstat`),
    // avoiding extra reads and parses.
    if source_shallow_eligible
        && !require_layout_snapshot
        && let Some(precheck) = adopted_precheck
        && precheck.snapshot.content_integrity == expected.as_ref()
        && precheck.snapshot.layout_content_integrity.is_none()
        && precheck.snapshot.metadata_basis == MetadataBasis::Strict
        && if precheck.snapshot_embedded {
            sidecar.tree_snapshot.as_ref() == Some(&precheck.snapshot)
        } else {
            sidecar.tree_snapshot.is_none()
                && super::warm_index::FileStamp::from_file_path(
                    &dir.join(super::integrity::TREE_SNAPSHOT_FILENAME),
                ) == Some(precheck.snapshot_stamp)
        }
        && let Some(recorded) = precheck.snapshot.shallow_guard()
        && let Some(live_guard) = read_shallow_package_guard_with_pkg_json_meta(
            &package_dir,
            prechecked_pkg_json_meta.as_ref(),
        )
        && ((clone_trust.non_racy_guard && live_guard.matches_non_racy(&recorded))
            || (clone_trust.guard
                && live_guard
                    .matches_clone_capture(&recorded, precheck.snapshot.cloned_after_nanos)))
    {
        return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
    }
    // Local-source objects enforce Tree integrity even under default Source
    // policy, so restored-store ctime relaxation only applies when this entry's
    // effective policy is Source.
    let trust_restored = source_policy && trust_restored_store_enabled(policy);
    let existing_snapshot = sidecar
        .tree_snapshot
        .as_ref()
        .cloned()
        .or_else(|| read_tree_snapshot(dir));
    if let Some(snapshot) = existing_snapshot.as_ref()
        && snapshot.content_integrity == expected.as_ref()
        && (!require_layout_snapshot || snapshot.layout_content_integrity.is_some())
    {
        let wants_guard = source_shallow_eligible && snapshot.layout_content_integrity.is_none();
        let observed_guard = if wants_guard {
            read_shallow_package_guard_with_pkg_json_meta(
                &package_dir,
                prechecked_pkg_json_meta.as_ref(),
            )
        } else {
            None
        };
        if let (Some(recorded_guard), Some(current_guard)) = (
            wants_guard.then(|| snapshot.shallow_guard()).flatten(),
            observed_guard,
        ) && match snapshot.metadata_basis {
            MetadataBasis::Strict => {
                (clone_trust.non_racy_guard && current_guard.matches_non_racy(&recorded_guard))
                    || (clone_trust.guard
                        && current_guard
                            .matches_clone_capture(&recorded_guard, snapshot.cloned_after_nanos))
            }
            MetadataBasis::ClonePreserved => {
                clone_trust.guard
                    && current_guard
                        .matches_clone_capture(&recorded_guard, snapshot.cloned_after_nanos)
            }
            MetadataBasis::StructuralWindow => false,
        } {
            return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
        }
        let warm_eligible = snapshot.layout_content_integrity.is_none();
        if snapshot.metadata_basis == MetadataBasis::ClonePreserved {
            if source_policy
                && let Some(mut hit) = clone_preserved_link_reuse(
                    dir,
                    &package_dir,
                    snapshot,
                    trust_restored,
                    allow_snapshot_writes,
                    clone_trust,
                    observed_guard,
                    sidecar_mtime,
                )?
            {
                hit.warm_index_eligible &= warm_eligible;
                return Ok(Some(hit));
            }
        } else if !trust_restored {
            let actual_metadata = compute_tree_metadata_integrity(&package_dir)?;
            if actual_metadata == snapshot.metadata_integrity {
                if !clone_trust.non_racy_guard && snapshot.shallow_guard().is_some() {
                    if !allow_snapshot_writes {
                        let mut hit = LinkEntryReuseHit::with_deferred_heal(
                            sidecar_mtime,
                            Some(DeferredLinkSnapshotHeal::DropGuard {
                                snapshot: Box::new(snapshot.clone()),
                            }),
                        );
                        hit.warm_index_eligible = warm_eligible;
                        return Ok(Some(hit));
                    }
                    if let Err(error) = drop_link_snapshot_guard(dir, snapshot) {
                        tracing::debug!(
                            target = %dir.display(),
                            "virtual store: replacing strict link whose shallow guard can't be dropped: {error}"
                        );
                        return Ok(None);
                    }
                    return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                        sidecar_mtime,
                        warm_eligible,
                    )));
                }
                if allow_snapshot_writes && wants_guard && clone_trust.non_racy_guard {
                    if let Some(guard) = observed_guard {
                        refresh_link_snapshot_shallow_guard_with_guard_best_effort(
                            dir,
                            snapshot,
                            &actual_metadata,
                            snapshot.metadata_integrity_no_ctime.as_deref(),
                            guard,
                        );
                    }
                    return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                        sidecar_mtime,
                        warm_eligible,
                    )));
                }
                let deferred =
                    (!allow_snapshot_writes && wants_guard && clone_trust.non_racy_guard)
                        .then_some(observed_guard)
                        .flatten()
                        .filter(|guard| guard.is_non_racy())
                        .map(|observed_guard| DeferredLinkSnapshotHeal::ShallowGuard {
                            snapshot: Box::new(snapshot.clone()),
                            expected_metadata: actual_metadata,
                            expected_no_ctime: snapshot.metadata_integrity_no_ctime.clone(),
                            observed_guard,
                        });
                let mut hit = LinkEntryReuseHit::with_deferred_heal(sidecar_mtime, deferred);
                hit.warm_index_eligible = warm_eligible;
                return Ok(Some(hit));
            }
        } else {
            let actual_metadata = compute_tree_metadata_integrities(&package_dir)?;
            if actual_metadata.metadata == snapshot.metadata_integrity {
                if !clone_trust.non_racy_guard && snapshot.shallow_guard().is_some() {
                    if !allow_snapshot_writes {
                        let mut hit = LinkEntryReuseHit::with_deferred_heal(
                            sidecar_mtime,
                            Some(DeferredLinkSnapshotHeal::DropGuard {
                                snapshot: Box::new(snapshot.clone()),
                            }),
                        );
                        hit.warm_index_eligible = warm_eligible;
                        return Ok(Some(hit));
                    }
                    if let Err(error) = drop_link_snapshot_guard(dir, snapshot) {
                        tracing::debug!(
                            target = %dir.display(),
                            "virtual store: replacing strict link whose shallow guard can't be dropped: {error}"
                        );
                        return Ok(None);
                    }
                    return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                        sidecar_mtime,
                        warm_eligible,
                    )));
                }
                if allow_snapshot_writes && wants_guard && clone_trust.non_racy_guard {
                    if let Some(guard) = observed_guard {
                        refresh_link_snapshot_shallow_guard_with_guard_best_effort(
                            dir,
                            snapshot,
                            &actual_metadata.metadata,
                            Some(&actual_metadata.metadata_no_ctime),
                            guard,
                        );
                    }
                    return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                        sidecar_mtime,
                        warm_eligible,
                    )));
                }
                let deferred =
                    (!allow_snapshot_writes && wants_guard && clone_trust.non_racy_guard)
                        .then_some(observed_guard)
                        .flatten()
                        .filter(|guard| guard.is_non_racy())
                        .map(|observed_guard| DeferredLinkSnapshotHeal::ShallowGuard {
                            snapshot: Box::new(snapshot.clone()),
                            expected_metadata: actual_metadata.metadata,
                            expected_no_ctime: Some(actual_metadata.metadata_no_ctime),
                            observed_guard,
                        });
                let mut hit = LinkEntryReuseHit::with_deferred_heal(sidecar_mtime, deferred);
                hit.warm_index_eligible = warm_eligible;
                return Ok(Some(hit));
            }
            if snapshot.metadata_integrity_no_ctime.as_deref()
                == Some(actual_metadata.metadata_no_ctime.as_str())
            {
                // Never overwrite strict `metadata_integrity` or strict shallow
                // guards from a ctime-free restored-store match so turning off
                // `LPM_TRUST_RESTORED_STORE` enforces content verification once.
                return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                    sidecar_mtime,
                    false,
                )));
            }
            tracing::debug!(
                target = %dir.display(),
                "LPM_TRUST_RESTORED_STORE enabled but ctime-free link metadata digest missed; falling back to content verification"
            );
        }
    }

    if require_layout_snapshot
        && !existing_snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.content_integrity == expected.as_ref()
                && snapshot.layout_content_integrity.is_some()
        })
    {
        return Ok(None);
    }

    let object_snapshot = read_object_tree_snapshot(object_dir);
    let has_layout_override = existing_snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.layout_content_integrity.is_some());
    let primary_schema = if source_policy && !has_layout_override {
        object_snapshot
            .as_ref()
            .filter(|snapshot| snapshot.content_integrity != expected.as_ref())
            .map_or(TreeContentSchema::SequentialV1, |snapshot| {
                snapshot.content_schema()
            })
    } else {
        existing_snapshot
            .as_ref()
            .map(|snapshot| snapshot.content_schema())
            .or_else(|| {
                object_snapshot
                    .as_ref()
                    .map(|snapshot| snapshot.content_schema())
            })
            .unwrap_or(TreeContentSchema::SequentialV1)
    };
    let actual = compute_object_tree_integrities_for_schema(&package_dir, primary_schema)?;
    if !require_layout_snapshot && actual.content == expected.as_ref() {
        if allow_snapshot_writes {
            write_link_tree_snapshot_best_effort(
                dir,
                &package_dir,
                &actual,
                clone_trust.non_racy_guard,
            );
            return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
        }
        return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
            sidecar_mtime,
            Some(DeferredLinkSnapshotHeal::FullSnapshot {
                integrities: actual,
                record_guard: clone_trust.non_racy_guard,
            }),
        )));
    }
    if existing_snapshot.as_ref().is_some_and(|snapshot| {
        snapshot.content_integrity == expected.as_ref()
            && snapshot.layout_content_integrity.as_deref() == Some(actual.content.as_str())
    }) {
        if allow_snapshot_writes {
            if let Err(error) =
                write_tree_snapshot_with_layout_content(dir, expected.as_ref(), &actual)
            {
                tracing::debug!(
                    target = %dir.display(),
                    "virtual store: failed to refresh link layout snapshot: {error}"
                );
            }
            return Ok(Some(LinkEntryReuseHit::clean_with_warm_eligibility(
                sidecar_mtime,
                false,
            )));
        }
        return Ok(Some(LinkEntryReuseHit::with_deferred_heal_non_warm(
            sidecar_mtime,
            Some(DeferredLinkSnapshotHeal::LayoutSnapshot {
                content_integrity: expected.into_owned(),
                actual,
            }),
        )));
    }
    if require_layout_snapshot {
        return Ok(None);
    }
    if source_policy {
        let object_adopted = !object_dir.exists()
            && read_object_record(object_dir).is_some_and(|record| {
                record.source_sri == source_sri && record.adopted_link_pkg_dir.is_some()
            });
        if let Some(obj_snapshot) = object_snapshot.as_ref()
            && obj_snapshot.content_integrity != expected.as_ref()
            && (object_adopted
                || object_snapshot_matches_live_object(object_dir, source_sri, obj_snapshot)?)
        {
            if obj_snapshot.content_schema() == actual.content_schema
                && actual.content == obj_snapshot.content_integrity
            {
                let integrities = TreeIntegrities {
                    content: expected.as_ref().to_owned(),
                    metadata: actual.metadata,
                    metadata_no_ctime: actual.metadata_no_ctime,
                    stats: actual.stats,
                    content_schema: actual.content_schema,
                };
                if allow_snapshot_writes {
                    write_link_tree_snapshot_best_effort(
                        dir,
                        &package_dir,
                        &integrities,
                        clone_trust.non_racy_guard,
                    );
                    return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
                }
                return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
                    sidecar_mtime,
                    Some(DeferredLinkSnapshotHeal::FullSnapshot {
                        integrities,
                        record_guard: clone_trust.non_racy_guard,
                    }),
                )));
            }
            if obj_snapshot.content_schema() != actual.content_schema {
                let alt = compute_object_tree_integrities_for_schema(
                    &package_dir,
                    obj_snapshot.content_schema(),
                )?;
                if alt.content == obj_snapshot.content_integrity {
                    let integrities = TreeIntegrities {
                        content: expected.as_ref().to_owned(),
                        metadata: alt.metadata,
                        metadata_no_ctime: alt.metadata_no_ctime,
                        stats: alt.stats,
                        content_schema: alt.content_schema,
                    };
                    if allow_snapshot_writes {
                        write_link_tree_snapshot_best_effort(
                            dir,
                            &package_dir,
                            &integrities,
                            clone_trust.non_racy_guard,
                        );
                        return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
                    }
                    return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
                        sidecar_mtime,
                        Some(DeferredLinkSnapshotHeal::FullSnapshot {
                            integrities,
                            record_guard: clone_trust.non_racy_guard,
                        }),
                    )));
                }
            }
        }
        if !object_adopted && link_tree_matches_object_tree(&actual, object_dir)? {
            let integrities = TreeIntegrities {
                content: expected.as_ref().to_owned(),
                metadata: actual.metadata,
                metadata_no_ctime: actual.metadata_no_ctime,
                stats: actual.stats,
                content_schema: actual.content_schema,
            };
            if allow_snapshot_writes {
                write_link_tree_snapshot_best_effort(
                    dir,
                    &package_dir,
                    &integrities,
                    clone_trust.non_racy_guard,
                );
                return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
            }
            return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
                sidecar_mtime,
                Some(DeferredLinkSnapshotHeal::FullSnapshot {
                    integrities,
                    record_guard: clone_trust.non_racy_guard,
                }),
            )));
        }
    } else {
        let known_same_schema = object_snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.content_schema() == primary_schema
                && snapshot.content_integrity == expected.as_ref()
        });
        if !known_same_schema {
            let alternate_schema = match primary_schema {
                TreeContentSchema::SequentialV1 => TreeContentSchema::EntryDigestV2,
                TreeContentSchema::EntryDigestV2 => TreeContentSchema::SequentialV1,
            };
            let alternate =
                compute_object_tree_integrities_for_schema(&package_dir, alternate_schema)?;
            if alternate.content == expected.as_ref() {
                if allow_snapshot_writes {
                    write_link_tree_snapshot_best_effort(
                        dir,
                        &package_dir,
                        &alternate,
                        clone_trust.non_racy_guard,
                    );
                    return Ok(Some(LinkEntryReuseHit::clean(sidecar_mtime)));
                }
                return Ok(Some(LinkEntryReuseHit::with_deferred_heal(
                    sidecar_mtime,
                    Some(DeferredLinkSnapshotHeal::FullSnapshot {
                        integrities: alternate,
                        record_guard: clone_trust.non_racy_guard,
                    }),
                )));
            }
        }
    }
    Ok(None)
}

/// Whether the object marker at `marker` is a regular file, failing on one
/// that exists as anything else so garbage collection never treats a
/// tampered object as missing.
fn object_marker_is_file(marker: &Path) -> Result<bool, LpmError> {
    match std::fs::symlink_metadata(marker) {
        Ok(metadata) if metadata.is_file() && !lpm_common::is_symlink_or_junction(&metadata) => {
            Ok(true)
        }
        Ok(_) => Err(LpmError::Store(format!(
            "invalid object marker at {}",
            marker.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(LpmError::Store(format!(
            "cannot inspect object marker at {}: {error}",
            marker.display()
        ))),
    }
}

/// Confirm that an object's recorded tree snapshot still strictly matches the
/// live object directory and source sidecar before using its `content_integrity`
/// as the single-hash source-policy baseline.
fn object_snapshot_matches_live_object(
    object_dir: &Path,
    source_sri: &str,
    object_snapshot: &super::integrity::TreeSnapshot,
) -> Result<bool, LpmError> {
    match read_object_source_sri(object_dir) {
        Ok(Some(recorded_sri)) if recorded_sri == source_sri => {}
        _ => return Ok(false),
    }
    let live_metadata = compute_tree_metadata_integrity(object_dir)?;
    Ok(live_metadata == object_snapshot.metadata_integrity)
}

enum ExpectedWrapperSlots<'a> {
    Single(&'a str),
    Small {
        own_name: &'a str,
        deps: &'a [DepLink],
        unique_len: usize,
    },
    Set(std::collections::HashSet<&'a str>),
}

impl ExpectedWrapperSlots<'_> {
    #[inline]
    fn contains(&self, name: &str) -> bool {
        match self {
            Self::Single(own) => *own == name,
            Self::Small { own_name, deps, .. } => {
                *own_name == name || deps.iter().any(|dep| dep.local == name)
            }
            Self::Set(set) => set.contains(name),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Small { unique_len, .. } => *unique_len,
            Self::Set(set) => set.len(),
        }
    }
}

fn dependency_links_match(
    dir: &Path,
    key: &GraphKey,
    deps: &[DepLink],
    recorded: &[LinkMetaDep],
    allow_others: bool,
) -> Result<bool, LpmError> {
    if deps.len() != recorded.len() {
        return Ok(false);
    }
    if !deps.is_empty() {
        if deps.len() <= 8 {
            for (index, item) in recorded.iter().enumerate() {
                if recorded[..index]
                    .iter()
                    .any(|prior| prior.local == item.local)
                {
                    return Ok(false);
                }
            }
            for dep in deps {
                let Some(recorded) = recorded.iter().find(|entry| entry.local == dep.local) else {
                    return Ok(false);
                };
                if recorded.target_graph_key != dep.target.digest_hex()
                    || recorded.target_name != dep.target.name()
                    || recorded.target_version != dep.target.version()
                {
                    return Ok(false);
                }
            }
        } else {
            let by_local: std::collections::HashMap<_, _> = recorded
                .iter()
                .map(|dep| (dep.local.as_str(), dep))
                .collect();
            if by_local.len() != deps.len() {
                return Ok(false);
            }
            // Validate recorded metadata before touching the filesystem so mismatched
            // link metadata fails without a `read_dir` scan.
            for dep in deps {
                let Some(recorded) = by_local.get(dep.local.as_str()) else {
                    return Ok(false);
                };
                if recorded.target_graph_key != dep.target.digest_hex()
                    || recorded.target_name != dep.target.name()
                    || recorded.target_version != dep.target.version()
                {
                    return Ok(false);
                }
            }
        }
    }
    let node_modules = dir.join(LINK_NODE_MODULES);
    let expected_slots = if deps.is_empty() {
        ExpectedWrapperSlots::Single(key.name())
    } else if deps.len() <= 8 {
        let mut unique_len = 1;
        for (index, dep) in deps.iter().enumerate() {
            if dep.local != key.name()
                && !deps[..index].iter().any(|prior| prior.local == dep.local)
            {
                unique_len += 1;
            }
        }
        ExpectedWrapperSlots::Small {
            own_name: key.name(),
            deps,
            unique_len,
        }
    } else {
        let mut set = std::collections::HashSet::with_capacity(deps.len() + 1);
        set.insert(key.name());
        set.extend(deps.iter().map(|dep| dep.local.as_str()));
        ExpectedWrapperSlots::Set(set)
    };
    if !is_real_link_directory(dir)?
        || !wrapper_slots_match(&node_modules, key.name(), &expected_slots, allow_others)?
    {
        return Ok(false);
    }
    for dep in deps {
        let (link, expected) = sibling_link_paths(&node_modules, dep, key)?;
        if dep.local == key.name() {
            let mut nested = node_modules.join(key.name());
            nested.push(LINK_NODE_MODULES);
            if !is_real_link_directory(&nested)? {
                return Ok(false);
            }
            if let Some((scope, _)) = dep.local.split_once('/') {
                nested.push(scope);
                if !is_real_link_directory(&nested)? {
                    return Ok(false);
                }
            }
        }
        let actual = match std::fs::read_link(&link) {
            Ok(target) => target,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::NotADirectory
                        | std::io::ErrorKind::InvalidInput
                ) =>
            {
                return Ok(false);
            }
            #[cfg(windows)]
            Err(error)
                if error.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_NOT_A_REPARSE_POINT as i32) =>
            {
                return Ok(false);
            }
            Err(error) => {
                return Err(LpmError::Store(format!(
                    "failed to read dependency link {}: {error}",
                    link.display()
                )));
            }
        };
        if actual != expected {
            #[cfg(windows)]
            if actual.is_absolute()
                && lpm_common::link_targets_equivalent(&actual, &link, &expected)
            {
                continue;
            }
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_real_link_directory(path: &Path) -> Result<bool, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(LpmError::Store(format!(
            "failed to inspect link directory {}: {error}",
            path.display()
        ))),
    }
}

fn entry_is_real_link_directory(entry: &std::fs::DirEntry) -> Result<bool, LpmError> {
    #[cfg(not(windows))]
    {
        if let Ok(file_type) = entry.file_type() {
            return Ok(file_type.is_dir() && !file_type.is_symlink());
        }
    }
    is_real_link_directory(&entry.path())
}

fn wrapper_slots_match(
    node_modules: &Path,
    own_name: &str,
    expected: &ExpectedWrapperSlots<'_>,
    allow_others: bool,
) -> Result<bool, LpmError> {
    if !is_real_link_directory(node_modules)? {
        return Ok(false);
    }
    if allow_others {
        let own_scope_is_real = match own_name.split_once('/') {
            Some((scope, _)) => is_real_link_directory(&node_modules.join(scope))?,
            None => true,
        };
        return Ok(own_scope_is_real && is_real_link_directory(&node_modules.join(own_name))?);
    }
    let mut found = 0;
    let mut scoped_local = String::new();
    for entry in std::fs::read_dir(node_modules)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Ok(false);
        };
        if name.starts_with('@') {
            if !entry_is_real_link_directory(&entry)? {
                return Ok(false);
            }
            let mut scoped_count = 0;
            for child in std::fs::read_dir(entry.path())? {
                let child = child?;
                let child_name = child.file_name();
                let Some(child_name) = child_name.to_str() else {
                    return Ok(false);
                };
                scoped_local.clear();
                scoped_local.reserve(name.len() + 1 + child_name.len());
                scoped_local.push_str(name);
                scoped_local.push('/');
                scoped_local.push_str(child_name);
                if !expected.contains(scoped_local.as_str())
                    || (scoped_local == own_name && !entry_is_real_link_directory(&child)?)
                {
                    return Ok(false);
                }
                scoped_count += 1;
            }
            if scoped_count == 0 {
                return Ok(false);
            }
            found += scoped_count;
        } else {
            if !expected.contains(name)
                || (name == own_name && !entry_is_real_link_directory(&entry)?)
            {
                return Ok(false);
            }
            found += 1;
        }
    }
    Ok(found == expected.len())
}

/// The sidecar time of the linked-directory entry at `final_dir` when it
/// holds the link to `directory` under `graph_key`; `None` when it doesn't.
fn linked_directory_entry_mtime(
    final_dir: &Path,
    graph_key: &GraphKey,
    graph_key_digest: &str,
    directory: &Path,
) -> Option<Option<std::time::SystemTime>> {
    let package_dir = link_entry_package_dir(final_dir, graph_key);
    let linked = std::fs::read_link(&package_dir).ok()?;
    if !lpm_common::link_targets_equivalent(&linked, &package_dir, directory) {
        return None;
    }
    let sidecar_path = final_dir.join(LINK_META_FILENAME);
    let meta = LinkMeta::read_from(final_dir).ok()?;
    (meta.linked_directory && meta.graph_key_digest_hex == graph_key_digest).then(|| {
        std::fs::symlink_metadata(&sidecar_path)
            .and_then(|metadata| metadata.modified())
            .ok()
    })
}

pub(super) fn link_entry_package_dir(dir: &Path, key: &GraphKey) -> PathBuf {
    let capacity = dir.as_os_str().len() + LINK_NODE_MODULES.len() + key.name().len() + 2;
    let mut path = PathBuf::with_capacity(capacity);
    path.push(dir);
    path.push(LINK_NODE_MODULES);
    path.push(key.name());
    path
}

/// Whether `dir` holds every file, folder and link of an object's `folder`
/// with the same contents, among any others.
fn holds_files_of(dir: &Path, folder: &Path, is_object_root: bool) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        if is_object_root
            && crate::v2::tree_hash::is_object_metadata_sidecar_file_name(&entry.file_name())
        {
            continue;
        }
        let (original, held) = (entry.path(), dir.join(entry.file_name()));
        let expected = std::fs::symlink_metadata(&original)?;
        let actual = match std::fs::symlink_metadata(&held) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let same = if expected.is_dir() {
            actual.is_dir() && holds_files_of(&held, &original, false)?
        } else if expected.is_file() {
            actual.is_file() && actual.len() == expected.len() && same_contents(&held, &original)?
        } else {
            actual.file_type() == expected.file_type()
                && std::fs::read_link(&held)? == std::fs::read_link(&original)?
        };
        if !same {
            return Ok(false);
        }
    }
    Ok(true)
}

fn same_contents(one: &Path, other: &Path) -> std::io::Result<bool> {
    use std::io::BufRead as _;
    let open = |path| {
        std::fs::File::open(path).map(|file| std::io::BufReader::with_capacity(64 * 1024, file))
    };
    let (mut one, mut other) = (open(one)?, open(other)?);
    loop {
        let (left, right) = (one.fill_buf()?, other.fill_buf()?);
        let length = left.len().min(right.len());
        if length == 0 {
            return Ok(left.len() == right.len());
        }
        if left[..length] != right[..length] {
            return Ok(false);
        }
        one.consume(length);
        other.consume(length);
    }
}

fn link_tree_matches_object_tree(
    link_integrities: &TreeIntegrities,
    object_dir: &Path,
) -> Result<bool, LpmError> {
    let object_integrities =
        compute_object_tree_integrities_for_schema(object_dir, link_integrities.content_schema)?;
    Ok(link_integrities.content == object_integrities.content)
}

/// Process-wide striped mutexes serializing local-source snapshot populates.
/// Hash collisions only reduce concurrency; the fixed stripe count bounds
/// memory in long-lived processes that consume many distinct local sources.
fn local_source_populate_lock(object_dir: &Path) -> &'static std::sync::Mutex<()> {
    use std::hash::{Hash, Hasher};

    const LOCK_SHARDS: usize = 256;
    static LOCKS: std::sync::OnceLock<Box<[std::sync::Mutex<()>]>> = std::sync::OnceLock::new();
    let locks = LOCKS.get_or_init(|| {
        std::iter::repeat_with(|| std::sync::Mutex::new(()))
            .take(LOCK_SHARDS)
            .collect()
    });
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    object_dir.hash(&mut hasher);
    &locks[hasher.finish() as usize % LOCK_SHARDS]
}

fn record_local_source_fingerprint(
    object_dir: &Path,
    fingerprint: Option<&LocalSourceFingerprint>,
) {
    let Some(fingerprint) = fingerprint else {
        return;
    };
    if let Err(error) = write_local_source_fingerprint(object_dir, fingerprint) {
        tracing::warn!(
            target = %object_dir.display(),
            "virtual-store local-source object: failed to record source fingerprint: {error}"
        );
    }
}

pub struct VolumePopulatePermit;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn volume_populate_gate() -> &'static (std::sync::Mutex<usize>, std::sync::Condvar) {
    static GATE: std::sync::OnceLock<(std::sync::Mutex<usize>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| (std::sync::Mutex::new(0), std::sync::Condvar::new()))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for VolumePopulatePermit {
    fn drop(&mut self) {
        let (lock, cvar) = volume_populate_gate();
        let mut active = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = active.saturating_sub(1);
        cvar.notify_one();
    }
}

impl Store {
    /// Returns `(readonly_files, clean_package_root)` from the object's
    /// sidecar `ObjectRecord` (if present). Used by project-local linking to
    /// skip redundant per-file `fstatat` checks on Linux/Windows immutable
    /// hardlink objects and skip post-`clonefile` `chmod`/marker scans on macOS.
    pub fn object_materialization_flags(&self, sri: &str) -> (bool, bool) {
        let Ok(object_dir) = self.paths.object_dir(sri) else {
            return (false, false);
        };
        read_object_record(&object_dir)
            .map_or((false, false), |r| (r.readonly_files, r.clean_package_root))
    }

    /// Probe once whether `virtual_store_root` lives on a volume whose kernel
    /// metadata lock serializes concurrent mutations (macOS APFS or Linux btrfs).
    pub fn path_needs_project_populate_cap(_virtual_store_root: &Path) -> bool {
        #[cfg(target_os = "macos")]
        {
            macos_volume_is_apfs(_virtual_store_root)
        }
        #[cfg(target_os = "linux")]
        {
            linux_path_needs_populate_cap(_virtual_store_root)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Acquire a bounded volume-populate permit using a previously cached
    /// [`Self::path_needs_project_populate_cap`] result so callers avoid
    /// repeating per-package `statfs` + `stat` calls.
    pub fn acquire_project_populate_permit_if(needs_cap: bool) -> Option<VolumePopulatePermit> {
        Self::acquire_project_populate_permit_for(needs_cap, false)
    }

    /// Acquire a bounded volume-populate permit when mutating a volume whose
    /// kernel metadata/reflink lock degrades above a small writer cap.
    ///
    /// On Linux btrfs, `linkat(2)` hardlinks do not trigger reflink extent-tree
    /// contention, so the 2-writer cap is bypassed when `using_hardlinks` is true.
    pub fn acquire_project_populate_permit_for(
        needs_cap: bool,
        using_hardlinks: bool,
    ) -> Option<VolumePopulatePermit> {
        #[cfg(target_os = "macos")]
        {
            let _ = using_hardlinks;
            needs_cap.then(acquire_volume_populate_permit)
        }
        #[cfg(target_os = "linux")]
        {
            (needs_cap && !using_hardlinks).then(acquire_volume_populate_permit)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (needs_cap, using_hardlinks);
            None
        }
    }

    /// Acquire a bounded volume-populate permit when writing to a volume whose
    /// kernel metadata lock serializes concurrent mutations (macOS APFS or
    /// Linux btrfs). Probes `_virtual_store_root` directly (never reusing the
    /// global store's own volume flag) so cross-volume installs remain exact.
    pub fn acquire_project_populate_permit(
        &self,
        virtual_store_root: &Path,
    ) -> Option<VolumePopulatePermit> {
        Self::acquire_project_populate_permit_if(Self::path_needs_project_populate_cap(
            virtual_store_root,
        ))
    }
}

/// APFS and Linux btrfs serialize concurrent metadata/reflink commits on a
/// volume lock; capping concurrent mutating link populates avoids contention
/// while allowing read-only reuse checks (and ext4/xfs/tmpfs writes) to scale.
/// [`acquire_volume_populate_permit`], with how long it waited.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn timed_volume_populate_permit() -> (VolumePopulatePermit, u64) {
    let start = std::time::Instant::now();
    let permit = acquire_volume_populate_permit();
    (permit, nanos_between(start, std::time::Instant::now()))
}

/// Best-effort removal of root-level OS file-manager junk files (`.DS_Store`,
/// `Thumbs.db`, `desktop.ini`) from a verified adopted package directory before
/// copying or promoting it. Only removes regular non-symlink files.
fn strip_root_os_junk_files(dir: &Path) {
    let _ = try_strip_root_os_junk_files(dir);
}

/// Fallible removal of root-level OS file-manager junk files (`.DS_Store`,
/// `Thumbs.db`, `desktop.ini`). Returns an error if a present regular junk
/// file cannot be unlinked (for example on a read-only directory).
fn try_strip_root_os_junk_files(dir: &Path) -> std::io::Result<()> {
    try_strip_named_root_os_junk_files(dir, &super::tree_hash::ROOT_OS_JUNK_NAMES)
}

fn try_strip_named_root_os_junk_files(dir: &Path, names: &[&str]) -> std::io::Result<()> {
    for name in names {
        let candidate = dir.join(name);
        match candidate.symlink_metadata() {
            Ok(meta) if meta.file_type().is_file() => {
                if let Err(err) = std::fs::remove_file(&candidate)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(err);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn acquire_volume_populate_permit() -> VolumePopulatePermit {
    // On macOS APFS, cap concurrent mutating link populates to the host CPU
    // count in [2, 6] (3 on 3-vCPU CI runners, up to 6 on multi-core Apple
    // Silicon). Linux btrfs copy/reflink populates cap at 2 concurrent writers.
    #[cfg(target_os = "macos")]
    let max_writers: usize = lpm_common::resources::effective_cpu_count().clamp(2, 6);
    #[cfg(target_os = "linux")]
    let max_writers: usize = 2;
    let (lock, cvar) = volume_populate_gate();
    let mut active = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while *active >= max_writers {
        active = cvar
            .wait(active)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    *active += 1;
    VolumePopulatePermit
}

#[cfg(target_os = "linux")]
impl Store {
    fn needs_linux_populate_cap(&self) -> bool {
        *self
            .cap_concurrent_link_populates
            .get_or_init(|| linux_path_needs_populate_cap(&self.paths.links_root()))
    }
}

impl Store {
    /// Whether the store's volume is one where copying objects for their link
    /// entries ahead of linking pays off: APFS or native btrfs. Their
    /// metadata lock serializes link writes, so the link phase waits on each
    /// copy, and their clones make the copies cheap.
    pub fn copies_link_entries_early(&self) -> bool {
        if !self.package_import_method.allows_reflink() {
            return false;
        }
        #[cfg(test)]
        if self.copies_link_entries_early_on_any_volume {
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            macos_volume_is_apfs(self.paths.root()) && !self.uses_direct_link_rename()
        }
        // Native btrfs only when direct-link-rename is inactive (e.g. Tree
        // integrity policy or source analysis enabled): through overlayfs a
        // reflink fails and every copy is a byte copy, while direct-rename
        // dominates precloning under default Source policy.
        #[cfg(target_os = "linux")]
        {
            super::fs_util::linux_copy::statfs_type_cached(self.paths.root())
                == Some(super::fs_util::linux_copy::BTRFS_SUPER_MAGIC)
                && !self.uses_direct_link_rename()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Whether link reuse may take a clone-preserved snapshot's guard at once:
    /// the volume records trustworthy clone change times and the process
    /// hasn't called [`distrust_clone_guards`].
    fn trusts_clone_guards(&self) -> bool {
        self.clone_trust().guard
    }

    fn clone_trust(&self) -> CloneTrust {
        let volume = self.records_clone_change_times();
        #[cfg(test)]
        if self.distrusts_clone_guards {
            return CloneTrust {
                volume,
                non_racy_guard: false,
                guard: false,
            };
        }
        let non_racy_guard = !clone_guards_distrusted();
        CloneTrust {
            volume,
            non_racy_guard,
            guard: volume && non_racy_guard,
        }
    }

    /// Whether links populated on this store's volume can rely on fine-grained
    /// kernel-managed change times (`ctime`) in place of waiting out the 2s
    /// racily-clean window: APFS on macOS and local Linux 6.13+ `FS_MGTIME`
    /// filesystems (`ext4`/`xfs`/`btrfs`/`tmpfs`) advance `ctime` at
    /// sub-millisecond granularity on any post-`stat` mutation.
    fn records_clone_change_times(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            *self
                .volume_is_apfs
                .get_or_init(|| macos_volume_is_apfs(&self.paths.links_root()))
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(&cached) = self.volume_has_fine_ctime.get() {
                return cached;
            }
            if let Some(probed) =
                linux_volume_has_fine_ctime(&self.paths.links_root(), self.paths.root())
            {
                let _ = self.volume_has_fine_ctime.set(probed);
                return probed;
            }
            false
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Returns `true` when the store lives on a filesystem whose volume-wide
    /// metadata lock serializes concurrent directory writes and removals
    /// (macOS APFS and Linux btrfs).
    pub fn uses_serialized_volume_metadata(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(target_os = "linux")]
        {
            self.needs_linux_populate_cap()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_volume_is_apfs(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut candidate = path;
    while !candidate.exists() {
        match candidate.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => candidate = parent,
            _ => {
                candidate = Path::new(".");
                break;
            }
        }
    }
    let Ok(c_path) = CString::new(candidate.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c_path` is NUL-terminated and `stats` points to writable,
    // properly aligned storage that is read only after a successful call.
    if unsafe { libc::statfs(c_path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `statfs` returned success and initialized the output structure.
    let stats = unsafe { stats.assume_init() };
    stats
        .f_fstypename
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .eq(*b"apfs")
}

const GLOBAL_OBJECT_MOVE_LOCK_STRIPES: usize = 1024;

/// Process-global striped `RwLock` shared across ALL `Store` handles pointing
/// at the same store root (including concurrent workspace members that each
/// construct their own `Store::from_lpm_root`). Direct rename-adoption acquires
/// a non-blocking `try_write()`; all readers and publishers acquire shared
/// `read()`, so no lock ordering cycle is possible.
fn global_object_move_lock(store_root: &Path, sri: &str) -> &'static std::sync::RwLock<()> {
    static LOCKS: std::sync::OnceLock<
        Box<[std::sync::RwLock<()>; GLOBAL_OBJECT_MOVE_LOCK_STRIPES]>,
    > = std::sync::OnceLock::new();
    let locks = LOCKS.get_or_init(|| Box::new(std::array::from_fn(|_| std::sync::RwLock::new(()))));
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in store_root.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= 0xff;
    for byte in sri.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    &locks[(hash as usize) & (GLOBAL_OBJECT_MOVE_LOCK_STRIPES - 1)]
}

/// Cross-platform symlink/junction check for `std::fs::DirEntry` without extra
/// syscalls on Unix (`file_type.is_symlink()`) or Windows (`entry.metadata()`
/// reads `WIN32_FIND_DATAW`).
#[inline]
fn dir_entry_is_symlink_or_junction(
    entry: &std::fs::DirEntry,
    file_type: &std::fs::FileType,
) -> bool {
    #[cfg(windows)]
    {
        file_type.is_symlink()
            || entry
                .metadata()
                .is_ok_and(|meta| lpm_common::is_symlink_or_junction(&meta))
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        file_type.is_symlink()
    }
}

/// Returns `true` when `dir`'s mtime is at least 5 seconds old so reflinking
/// smaller warm files (`>= 4 KiB`) avoids flushing dirty pages from an object
/// extracted earlier in the same cold install.
fn object_dir_is_cold_aged(dir: &Path) -> bool {
    const WARM_REFLINK_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(5);
    std::fs::symlink_metadata(dir)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age >= WARM_REFLINK_MIN_AGE)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn acquire_paths_object_adopt_read_lock_or_readonly(
    paths: &StoreV2Paths,
    sri: &str,
) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
    let locks_root = paths.build_entry_locks_root();
    let lock_path = paths.object_adopt_lock_path(sri)?;
    if let Err(error) = ensure_store_tier_dir_locked_once(locks_root) {
        if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem
            || is_readonly_owned_real_dir(locks_root, &error)
        {
            return match lpm_common::try_acquire_existing_single_file_shared_lock(&lock_path) {
                Ok(handle) => Ok(handle),
                Err(LpmError::Io(e)) if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
                    Ok(None)
                }
                Err(err) => Err(err),
            };
        }
        return Err(LpmError::Store(format!(
            "failed to create virtual-store build-entry locks dir: {error}"
        )));
    }
    match lpm_common::acquire_single_file_shared_lock(lock_path.clone()) {
        Ok(handle) => Ok(Some(handle)),
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            Ok(None)
        }
        Err(_) if !locks_root.exists() => {
            invalidate_hardened_store_tier(locks_root);
            ensure_store_tier_dir_locked_once(locks_root).map_err(|error| {
                LpmError::Store(format!(
                    "failed to create virtual-store build-entry locks dir: {error}"
                ))
            })?;
            Ok(Some(lpm_common::acquire_single_file_shared_lock(
                lock_path,
            )?))
        }
        Err(error) => {
            if let Ok(Some(handle)) =
                lpm_common::try_acquire_existing_single_file_shared_lock(&lock_path)
            {
                return Ok(Some(handle));
            }
            #[cfg(unix)]
            if locks_root.is_dir()
                && std::fs::metadata(locks_root).is_ok_and(|m| m.permissions().readonly())
            {
                return Ok(None);
            }
            Err(error)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn acquire_paths_object_adopt_read_lock_or_readonly(
    paths: &StoreV2Paths,
    sri: &str,
) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
    let locks_root = paths.build_entry_locks_root();
    let lock_path = paths.object_adopt_lock_path(sri)?;
    let locks_dir_present = match harden_store_tier_once_if_present(locks_root) {
        Ok(present) => present,
        Err(error) if is_readonly_owned_real_dir(locks_root, &error) => true,
        Err(_) => return Ok(None),
    };
    if !locks_dir_present {
        return Ok(None);
    }
    match lpm_common::try_acquire_existing_single_file_shared_lock(&lock_path) {
        Ok(handle) => Ok(handle),
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn windows_open_dir_attributes(path: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()
}

#[cfg(windows)]
fn windows_path_is_local_ntfs_or_refs(path: &Path) -> bool {
    let mut candidate = path;
    let handle = loop {
        if let Some(file) = windows_open_dir_attributes(candidate) {
            break file;
        }
        match candidate.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => candidate = parent,
            _ => return false,
        }
    };
    lpm_common::volume::Volume::of(&handle)
        .is_ok_and(|vol| !vol.is_network() && matches!(vol.file_system(), "NTFS" | "ReFS"))
}

#[cfg(windows)]
fn windows_volume_serial(path: &Path) -> Option<u32> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    let handle = windows_open_dir_attributes(path)?;
    let mut serial = 0u32;
    // SAFETY: `handle` is live and `serial` is writable.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            handle.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    (ok != 0).then_some(serial)
}

#[cfg(windows)]
fn same_windows_volume_if_both_present(a: &Path, b: &Path) -> bool {
    match (windows_volume_serial(a), windows_volume_serial(b)) {
        (Some(sa), Some(sb)) => sa == sb,
        _ => true,
    }
}

/// Start timestamp for fine-grained `ctime` capture windows.
///
/// On Linux `FS_MGTIME`, an inode's initial `ctime` before its first `stat()`
/// uses `CLOCK_REALTIME_COARSE`, which can lag `CLOCK_REALTIME` by 1–4 ms.
/// Using `CLOCK_REALTIME_COARSE` here guarantees `start <= initial_ctime`.
fn populate_window_start_nanos() -> i128 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid writable `timespec` pointer.
        if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) } == 0 {
            return i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec);
        }
    }
    super::integrity::now_nanos()
}

/// Returns `true` when the running Linux kernel is `>= 6.13` (where
/// multigrain timestamps / `FS_MGTIME` landed in mainline).
#[cfg(target_os = "linux")]
fn linux_kernel_supports_mgtime() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let mut uts = std::mem::MaybeUninit::<libc::utsname>::uninit();
        // SAFETY: `uts` is a valid writable `libc::utsname` buffer.
        if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `uname` initialized `uts` on success.
        let uts = unsafe { uts.assume_init() };
        let release_cstr = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
        let Ok(release) = release_cstr.to_str() else {
            return false;
        };
        let mut parts = release.split('.');
        let major = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let minor = parts
            .next()
            .and_then(|s| {
                s.split(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|d| d.parse::<u32>().ok())
            })
            .unwrap_or(0);
        (major, minor) >= (6, 13)
    })
}

#[cfg(target_os = "linux")]
fn linux_coarse_realtime_nanos() -> Option<i128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `libc::timespec`.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) } == 0 {
        Some(i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec))
    } else {
        None
    }
}

/// Empirically probes (once per `st_dev` per process) whether `path` sits on a
/// local Linux filesystem (`ext4`/`xfs`/`btrfs`/`tmpfs`) whose kernel advances
/// `st_ctime` with sub-millisecond `FS_MGTIME` granularity within a single
/// `CLOCK_REALTIME_COARSE` tick.
///
/// Never walks above `store_root`, prefers `O_TMPFILE` (no directory entry or
/// crash leak), and returns `None` without poisoning the `st_dev` cache when
/// the directory does not exist yet or is read-only/unwritable.
#[cfg(target_os = "linux")]
fn linux_volume_has_fine_ctime(path: &Path, store_root: &Path) -> Option<bool> {
    use std::hash::{BuildHasher, Hasher};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    if !linux_kernel_supports_mgtime() {
        return Some(false);
    }

    let probe_dir = if super::integrity::is_real_directory(path) {
        path
    } else if super::integrity::is_real_directory(store_root) {
        store_root
    } else {
        return None;
    };

    let fs_type = super::fs_util::linux_copy::statfs_type_cached(probe_dir)?;
    if !matches!(
        fs_type,
        super::fs_util::linux_copy::EXT4_SUPER_MAGIC
            | super::fs_util::linux_copy::XFS_SB_MAGIC
            | super::fs_util::linux_copy::BTRFS_SUPER_MAGIC
            | super::fs_util::linux_copy::TMPFS_MAGIC
            | super::fs_util::linux_copy::F2FS_SUPER_MAGIC
            | super::fs_util::linux_copy::ZFS_SUPER_MAGIC
            | super::fs_util::linux_copy::BCACHEFS_SUPER_MAGIC
    ) {
        return Some(false);
    }

    let dir_meta = std::fs::symlink_metadata(probe_dir).ok()?;
    if !dir_meta.file_type().is_dir() {
        return None;
    }
    let dev = dir_meta.dev();

    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, bool>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Some(&cached) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&dev)
    {
        return Some(cached);
    }

    // Prefer an unlinked `O_TMPFILE` inode so probing never mutates `probe_dir`
    // mtime or leaks a dotfile on SIGKILL; fall back to a temporary file inside
    // `probe_dir` only if `O_TMPFILE` is unsupported on this filesystem.
    let mut cleanup_path: Option<PathBuf> = None;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(probe_dir)
    {
        Ok(file) => file,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            return None;
        }
        Err(_) => {
            static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nonce = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let probe_path = probe_dir.join(format!(
                ".lpm-ctime-probe.{}.{seq}.{nonce:016x}",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&probe_path)
            {
                Ok(file) => {
                    cleanup_path = Some(probe_path);
                    file
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                    ) =>
                {
                    return None;
                }
                Err(_) => return None,
            }
        }
    };

    let ctime_ns = |m: &std::fs::Metadata| -> i128 {
        i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec())
    };
    let mut proved_fine = false;
    let mut completed_within_single_tick = false;
    for iter in 0..8 {
        let Some(t0) = linux_coarse_realtime_nanos() else {
            break;
        };
        let (mode_a, mode_b) = if iter % 2 == 0 {
            (0o400, 0o600)
        } else {
            (0o600, 0o400)
        };
        let step = (|| -> Option<(i128, i128)> {
            // Perform BOTH mutations inside the `[t0, t1]` coarse-clock bracket
            // so `t0 == t1` guarantees that on any coarse-only or 1-second
            // filesystem both `fchmod`s stamp identical `c1 == c2`, making
            // `c2 > c1` mathematically impossible without `FS_MGTIME`.
            file.set_permissions(std::fs::Permissions::from_mode(mode_a))
                .ok()?;
            // `metadata()` sets `I_CTIME_QUERIED` on Linux 6.13+ `FS_MGTIME`.
            let c1 = ctime_ns(&file.metadata().ok()?);
            file.set_permissions(std::fs::Permissions::from_mode(mode_b))
                .ok()?;
            let c2 = ctime_ns(&file.metadata().ok()?);
            Some((c1, c2))
        })();
        let Some(t1) = linux_coarse_realtime_nanos() else {
            break;
        };
        let Some((c1, c2)) = step else {
            break;
        };
        if t0 == t1 {
            completed_within_single_tick = true;
            proved_fine = c2 > c1;
            break;
        }
    }
    drop(file);
    if let Some(path) = cleanup_path {
        let _ = std::fs::remove_file(path);
    }

    if !completed_within_single_tick {
        return None;
    }
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(dev, proved_fine);
    Some(proved_fine)
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        if raw[index] == b'\\'
            && index + 3 < raw.len()
            && matches!(raw[index + 1], b'0'..=b'3')
            && matches!(raw[index + 2], b'0'..=b'7')
            && matches!(raw[index + 3], b'0'..=b'7')
        {
            let value = ((raw[index + 1] - b'0') << 6)
                | ((raw[index + 2] - b'0') << 3)
                | (raw[index + 3] - b'0');
            out.push(value);
            index += 4;
        } else {
            out.push(raw[index]);
            index += 1;
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn linux_overlay_upperdir_from_mountinfo(path: &Path, mountinfo: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let mut best: Option<(usize, PathBuf)> = None;
    for line in mountinfo
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        let Some(mount_point_raw) = fields.get(4).copied() else {
            continue;
        };
        let Some(sep) = (6..fields.len()).find(|index| fields[*index] == b"-") else {
            continue;
        };
        if fields.get(sep + 1).copied() != Some(b"overlay") {
            continue;
        }
        let mount_point = PathBuf::from(std::ffi::OsString::from_vec(unescape_mountinfo_bytes(
            mount_point_raw,
        )));
        if !canonical.starts_with(&mount_point) {
            continue;
        }
        let options = fields.get(sep + 3).copied().unwrap_or_default();
        let Some(upper_raw) = options
            .split(|byte| *byte == b',')
            .find_map(|opt| opt.strip_prefix(b"upperdir="))
        else {
            continue;
        };
        let depth = mount_point.as_os_str().len();
        if best
            .as_ref()
            .is_none_or(|(best_depth, _)| depth >= *best_depth)
        {
            best = Some((
                depth,
                PathBuf::from(std::ffi::OsString::from_vec(unescape_mountinfo_bytes(
                    upper_raw,
                ))),
            ));
        }
    }
    best.map(|(_, upper)| upper)
}

#[cfg(target_os = "linux")]
fn container_runtime_bind_root_prefix(upper: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = upper.as_os_str().as_bytes();
    for (driver_marker, bind_subdir) in [
        (b"/overlay2/".as_slice(), b"/containers/".as_slice()),
        (b"/overlay/".as_slice(), b"/overlay-containers/".as_slice()),
    ] {
        if let Some(pos) = bytes
            .windows(driver_marker.len())
            .position(|window| window == driver_marker)
            && pos > 0
        {
            let mut prefix = Vec::with_capacity(pos + bind_subdir.len());
            prefix.extend_from_slice(&bytes[..pos]);
            prefix.extend_from_slice(bind_subdir);
            return Some(prefix);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_overlay_upperdir_is_btrfs_from_mountinfo(path: &Path, mountinfo: &[u8]) -> Option<bool> {
    use std::os::unix::ffi::OsStringExt;

    let upper = linux_overlay_upperdir_from_mountinfo(path, mountinfo)?;
    let expected_bind_prefix = container_runtime_bind_root_prefix(&upper);
    let mut best_mount: Option<(usize, &[u8])> = None;
    let mut best_container_bind: Option<(usize, &[u8])> = None;

    for line in mountinfo
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        let Some(mount_root_raw) = fields.get(3).copied() else {
            continue;
        };
        let Some(mount_point_raw) = fields.get(4).copied() else {
            continue;
        };
        let Some(sep) = (6..fields.len()).find(|index| fields[*index] == b"-") else {
            continue;
        };
        let Some(fs_type) = fields.get(sep + 1).copied() else {
            continue;
        };
        if fs_type == b"overlay" {
            continue;
        }
        let mount_point_bytes = unescape_mountinfo_bytes(mount_point_raw);
        let mount_point = PathBuf::from(std::ffi::OsString::from_vec(mount_point_bytes.clone()));
        if upper.starts_with(&mount_point) {
            let depth = mount_point.as_os_str().len();
            if best_mount
                .as_ref()
                .is_none_or(|(best_depth, _)| depth >= *best_depth)
            {
                best_mount = Some((depth, fs_type));
            }
        }
        if let Some(bind_prefix) = expected_bind_prefix.as_deref()
            && matches!(
                mount_point_bytes.as_slice(),
                b"/etc/resolv.conf" | b"/etc/hosts" | b"/etc/hostname"
            )
        {
            let mount_root_bytes = unescape_mountinfo_bytes(mount_root_raw);
            if mount_root_bytes.starts_with(bind_prefix) {
                let depth = mount_root_bytes.len();
                if best_container_bind
                    .as_ref()
                    .is_none_or(|(best_depth, _)| depth >= *best_depth)
                {
                    best_container_bind = Some((depth, fs_type));
                }
            }
        }
    }

    best_mount
        .or(best_container_bind)
        .map(|(_, fs_type)| fs_type == b"btrfs")
}

#[cfg(target_os = "linux")]
fn linux_path_needs_populate_cap(path: &Path) -> bool {
    use super::fs_util::linux_copy::{
        BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC, statfs_type_cached,
    };
    use std::os::unix::fs::MetadataExt;

    let dev = std::fs::metadata(path).ok().map(|m| m.dev());
    static DEV_CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, bool>>> =
        std::sync::OnceLock::new();
    if let Some(dev_id) = dev {
        let guard = DEV_CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&cached) = guard.get(&dev_id) {
            return cached;
        }
    }

    let needs_cap = match statfs_type_cached(path) {
        Some(BTRFS_SUPER_MAGIC) => true,
        Some(OVERLAYFS_SUPER_MAGIC) => {
            let Ok(mountinfo) =
                lpm_common::read_file_capped(Path::new("/proc/self/mountinfo"), 16 * 1024 * 1024)
            else {
                return false;
            };
            if let Some(upper) = linux_overlay_upperdir_from_mountinfo(path, &mountinfo)
                && upper.exists()
                && let Some(fs_type) = statfs_type_cached(&upper)
                && fs_type != OVERLAYFS_SUPER_MAGIC
            {
                fs_type == BTRFS_SUPER_MAGIC
            } else {
                linux_overlay_upperdir_is_btrfs_from_mountinfo(path, &mountinfo).unwrap_or(false)
            }
        }
        _ => false,
    };

    if let Some(dev_id) = dev {
        let mut guard = DEV_CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(dev_id, needs_cap);
    }
    needs_cap
}

#[cfg(unix)]
fn touch_dir_now_nofollow(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c_path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    loop {
        // SAFETY: `c_path` is NUL-terminated; `NULL` times sets mtime/atime
        // to the filesystem's current clock without following symlinks.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                std::ptr::null(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return true;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

fn verify_structural_window_record(
    tree_dir: &Path,
    record: &ObjectRecord,
    policy: ObjectIntegrityPolicy,
    strip_junk: bool,
) -> Result<bool, LpmError> {
    let Some((window_start, window_end)) = record
        .tree_snapshot
        .extracted_after_nanos
        .zip(record.tree_snapshot.snapshot_captured_at_nanos)
        .filter(|(start, end)| start <= end)
    else {
        return Ok(false);
    };
    let allow_restored_ctime = trust_restored_store_enabled(policy);
    let linux_readonly_hardlink_ctime_ok = cfg!(target_os = "linux") && record.readonly_files;
    if super::tree_hash::verify_tree_structural_window(
        tree_dir,
        &record.tree_snapshot.metadata_integrity,
        record.readonly_files,
        window_start,
        window_end,
        allow_restored_ctime,
        linux_readonly_hardlink_ctime_ok,
        false,
    )? {
        return Ok(true);
    }
    if super::tree_hash::verify_tree_structural_window(
        tree_dir,
        &record.tree_snapshot.metadata_integrity,
        record.readonly_files,
        window_start,
        window_end,
        allow_restored_ctime,
        linux_readonly_hardlink_ctime_ok,
        true,
    )? {
        if strip_junk {
            strip_root_os_junk_files(tree_dir);
        }
        return Ok(true);
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
enum LazyReadonlyConversionOutcome {
    Skipped,
    Converted { files: u64, bytes: u64 },
    EvictedCorrupt,
}

#[cfg(target_os = "linux")]
fn fchmod_regular_files_readonly_in_place(root: &Path) -> std::io::Result<()> {
    use std::ffi::{CStr, CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    const MAX_TRAVERSAL_DEPTH: usize = 256;

    struct DirStream(*mut libc::DIR);
    impl DirStream {
        fn from_fd(fd: OwnedFd) -> std::io::Result<Self> {
            let raw_fd = fd.into_raw_fd();
            // SAFETY: `raw_fd` is an owned directory descriptor; `fdopendir` takes ownership on success.
            let dir = unsafe { libc::fdopendir(raw_fd) };
            if dir.is_null() {
                let err = std::io::Error::last_os_error();
                // SAFETY: `fdopendir` failed, so we still own `raw_fd`.
                unsafe {
                    libc::close(raw_fd);
                }
                return Err(err);
            }
            Ok(Self(dir))
        }

        fn as_raw_fd(&self) -> libc::c_int {
            // SAFETY: `self.0` is a live `DIR*`.
            unsafe { libc::dirfd(self.0) }
        }
    }
    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: `self.0` is exclusively owned by this `DirStream`.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    fn walk(root: &Path, dir_fd: OwnedFd, dir_path: &Path, depth: usize) -> std::io::Result<()> {
        if depth > MAX_TRAVERSAL_DEPTH {
            return Err(std::io::Error::other(
                "store object directory nesting exceeded conversion limit",
            ));
        }
        let dir_stream = DirStream::from_fd(dir_fd)?;
        let raw_dir_fd = dir_stream.as_raw_fd();
        loop {
            // SAFETY: `__errno_location` returns this thread's valid errno pointer.
            unsafe {
                *libc::__errno_location() = 0;
            }
            // SAFETY: `dir_stream.0` is a live `DIR*`.
            let entry = unsafe { libc::readdir(dir_stream.0) };
            if entry.is_null() {
                // SAFETY: reading thread-local errno immediately after `readdir`.
                let err_code = unsafe { *libc::__errno_location() };
                if err_code != 0 {
                    return Err(std::io::Error::from_raw_os_error(err_code));
                }
                break;
            }
            // SAFETY: `entry` is non-null and `d_name` is NUL-terminated.
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_bytes = c_name.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let os_name = OsStr::from_bytes(name_bytes);
            if super::tree_hash::is_object_metadata_sidecar_name(root, dir_path, os_name) {
                continue;
            }
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `raw_dir_fd` is live, `c_name` is NUL-terminated, `st` is writable.
            if unsafe {
                libc::fstatat(
                    raw_dir_fd,
                    c_name.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fstatat` initialized `st`.
            let st = unsafe { st.assume_init() };
            match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => {
                    // SAFETY: `raw_dir_fd` is live and `c_name` is NUL-terminated.
                    let child_fd = unsafe {
                        libc::openat(
                            raw_dir_fd,
                            c_name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if child_fd < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // SAFETY: `child_fd` is exclusively owned.
                    let child_fd = unsafe { OwnedFd::from_raw_fd(child_fd) };
                    walk(root, child_fd, &dir_path.join(os_name), depth + 1)?;
                }
                libc::S_IFREG => {
                    // SAFETY: `raw_dir_fd` is live and `c_name` is NUL-terminated.
                    let file_fd = unsafe {
                        libc::openat(
                            raw_dir_fd,
                            c_name.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        )
                    };
                    if file_fd < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // SAFETY: `file_fd` is exclusively owned.
                    let file_fd = unsafe { OwnedFd::from_raw_fd(file_fd) };
                    let mut fst = std::mem::MaybeUninit::<libc::stat>::uninit();
                    // SAFETY: `file_fd` is live and `fst` is writable.
                    if unsafe { libc::fstat(file_fd.as_raw_fd(), fst.as_mut_ptr()) } != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // SAFETY: `fstat` initialized `fst`.
                    let fst = unsafe { fst.assume_init() };
                    if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
                        return Err(std::io::Error::other(
                            "store object entry changed away from regular file during conversion",
                        ));
                    }
                    let old_mode = fst.st_mode & 0o7777;
                    let new_mode = 0o444 | (old_mode & 0o111);
                    if old_mode != new_mode {
                        // SAFETY: `file_fd` is a verified regular file descriptor.
                        if unsafe { libc::fchmod(file_fd.as_raw_fd(), new_mode) } != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                }
                _ => {
                    return Err(std::io::Error::other(
                        "refusing to convert store object containing symlink or special file",
                    ));
                }
            }
        }
        Ok(())
    }

    let c_root = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: `c_root` is NUL-terminated.
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `root_fd` is a live owned directory descriptor.
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    walk(root, root_fd, root, 0)
}

mod checked_pins;

#[cfg(test)]
mod tests;
