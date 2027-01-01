//! Sidecar metadata that ships with every v2 link entry.
//!
//! The metadata file at `links/<graph-key>/.lpm-link-meta.json` makes
//! `lpm cache prune` traversable: given just the link directory, prune
//! can identify the source object + sibling targets without
//! filesystem-walking back through the clone/reflink/copy relationship,
//! which carries no traversable reference back to the source.
//!
//! Required for:
//! - **Object orphan detection** — materialization doesn't preserve
//!   a reverse pointer; `source_sri` carries it explicitly.
//! - **Link orphan detection** — BFS over `deps[].target_graph_key`.
//! - **Migration recovery** — a partially-populated link entry that
//!   crashed before metadata-write is detected by absent sidecar.
//! - **`--max-age` prune** — `last_referenced_at` updated on each
//!   install that resolves to this graph-key.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use lpm_common::LpmError;
use lpm_common::Timestamp;
use lpm_common::symlink::is_symlink_or_junction;
use serde::{Deserialize, Serialize};

use crate::v2::graph_key::GraphKey;

/// Sidecar file name. Lives at the root of every
/// `links/<graph-key>/` directory (not inside `node_modules/`).
pub const LINK_META_FILENAME: &str = ".lpm-link-meta.json";

/// Consolidated project-local virtual-store metadata index. Lives at
/// `<project>/node_modules/.lpm/.store-index` and maps `<graph-key>` dir names
/// to their [`LinkMeta`], avoiding one `.lpm-link-meta.json` write per package
/// inside project-local stores while remaining backwards-compatible with
/// per-entry `.lpm-link-meta.json` sidecars.
pub const PROJECT_STORE_INDEX_FILENAME: &str = ".store-index";

/// Cross-process lockfile serializing concurrent read-merge-write updates to
/// `<project>/node_modules/.lpm/.store-index`.
pub const PROJECT_STORE_INDEX_LOCK_FILENAME: &str = ".store-index.lock";

/// Legacy schema version accepted on read for pre-compaction `.store-index` files.
pub const PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION: u32 = 1;

/// Compact schema version accepted on read before canonical `objects/<sri>`
/// path elision was introduced in schema 3.
pub const PROJECT_STORE_INDEX_V2_SCHEMA_VERSION: u32 = 2;

/// Schema version of [`ProjectStoreIndex`].
///
/// Schema 3 omits the redundant per-entry `o` field whenever `object_path`
/// equals the canonical `objects/<sri-segment>` derived from `source_sri`
/// (reconstructing identical [`LinkMeta`] values while trimming ~24% off
/// `.store-index` size).
pub const PROJECT_STORE_INDEX_SCHEMA_VERSION: u32 = 3;

/// Maximum `.store-index` size accepted on read (64 MiB).
pub const PROJECT_STORE_INDEX_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum sidecar size `LinkMeta::read_from` will accept. Real
/// sidecars are a few hundred bytes (one `LinkMeta` + a `deps` list);
/// 256 KiB is several orders of magnitude of headroom while keeping
/// the diagnostic walk fast even when a hostile writer planted many
/// oversized files. Over-cap sidecars surface as `LpmError::Store` and
/// the bulk enumerators treat them like a malformed sidecar.
pub const LINK_META_MAX_BYTES: u64 = 256 * 1024;

/// Legacy schema version accepted on read for pre-embedded-snapshot stores.
pub const LINK_META_LEGACY_SCHEMA_VERSION: u32 = 1;

/// Schema version of the sidecar payload. Bump in lock-step with any
/// breaking field change. Readers MUST reject unknown versions and
/// treat the link entry as malformed. Prune must refuse an incomplete graph.
///
/// Schema 2 adds optional embedded `tree_snapshot` inside `.lpm-link-meta.json`
/// so older schema-1 writers cannot mutate a link entry in place without
/// observing its embedded snapshot guard.
pub const LINK_META_SCHEMA_VERSION: u32 = 2;

/// One sibling-symlink target recorded in [`LinkMeta::deps`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkMetaDep {
    /// Local name as it appears under
    /// `links/<graph-key>/node_modules/<local>/`. Matches the
    /// consumer's `package.json > dependencies` key (different from
    /// the canonical name only for npm aliases).
    pub local: String,
    /// Full BLAKE3 digest of the target's [`GraphKey`], lowercase hex.
    pub target_graph_key: String,
    /// Canonical name of the target package. Recorded so
    /// `lpm cache prune` can present human-readable diagnostics
    /// without round-tripping through the target's own sidecar.
    pub target_name: String,
    /// Exact resolved target version. Same rationale as
    /// `target_name` — keeps prune output readable.
    pub target_version: String,
}

/// Platform tuple as serialized inside [`LinkMeta`].
///
/// Stored separately from [`crate::v2::PlatformTuple`] so the on-disk
/// schema can evolve independently of the in-memory representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkMetaPlatform {
    pub os: String,
    pub cpu: String,
    /// `Some` only on Linux. Serialized as `null` elsewhere; round-trips
    /// faithfully.
    pub libc: Option<String>,
}

/// Lightweight header subset of [`LinkMeta`] used on hot lookup paths that
/// only need identity fields without allocating/deserializing `deps`,
/// `platform`, or timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct LinkMetaHeader {
    pub schema: u32,
    pub graph_key: String,
    pub graph_key_digest_hex: String,
    pub name: String,
    pub source_sri: String,
    #[serde(default)]
    pub linked_directory: bool,
    #[serde(default)]
    pub(crate) tree_snapshot: Option<crate::v2::integrity::TreeSnapshot>,
}

impl LinkMetaHeader {
    pub(crate) fn read_from(link_dir: &Path) -> Result<Self, LpmError> {
        let path = link_dir.join(LINK_META_FILENAME);
        let bytes = match lpm_common::read_text_file_capped_nofollow(&path, LINK_META_MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                if let Some((meta, _)) = ProjectStoreIndex::lookup_for_link_dir(link_dir) {
                    return Ok(Self {
                        schema: meta.schema,
                        graph_key: meta.graph_key,
                        graph_key_digest_hex: meta.graph_key_digest_hex,
                        name: meta.name,
                        source_sri: meta.source_sri,
                        linked_directory: meta.linked_directory,
                        tree_snapshot: meta.tree_snapshot,
                    });
                }
                return Err(map_link_meta_read_error(
                    &path,
                    lpm_common::BoundedReadError::NotFound { path: path.clone() },
                ));
            }
            Err(error) => return Err(map_link_meta_read_error(&path, error)),
        };
        let mut parsed: Self = serde_json::from_str(&bytes).map_err(|e| {
            LpmError::Store(format!(
                "malformed virtual-store link sidecar at {}: {e}",
                path.display()
            ))
        })?;
        if parsed.schema != LINK_META_SCHEMA_VERSION
            && parsed.schema != LINK_META_LEGACY_SCHEMA_VERSION
        {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has unsupported schema {} (expected {} or {})",
                path.display(),
                parsed.schema,
                LINK_META_LEGACY_SCHEMA_VERSION,
                LINK_META_SCHEMA_VERSION
            )));
        }
        if parsed.schema == LINK_META_LEGACY_SCHEMA_VERSION && parsed.tree_snapshot.is_some() {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} carries an embedded tree snapshot under legacy schema {}",
                path.display(),
                LINK_META_LEGACY_SCHEMA_VERSION
            )));
        }
        if let Err(why) = validate_name_for_path_join(&parsed.name) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has unsafe name {:?}: {why}",
                path.display(),
                parsed.name
            )));
        }
        if !is_lower_hex_digest(&parsed.graph_key_digest_hex) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has invalid graph-key digest",
                path.display()
            )));
        }
        if parsed
            .tree_snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.is_valid())
        {
            parsed.tree_snapshot = None;
        }
        Ok(parsed)
    }
}

/// Complete sidecar payload for one link entry.
///
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkMeta {
    /// Schema version. Always [`LINK_META_SCHEMA_VERSION`] for files
    /// this build of lpm writes; readers reject unknown values.
    pub schema: u32,
    /// Self-reference: the directory-name form of this entry's
    /// [`GraphKey`] (`<safe>@<ver>+<short_hex>`). Repeated here so
    /// prune doesn't need to parse the parent dir name to learn it.
    pub graph_key: String,
    /// Full 64-hex-char BLAKE3 digest of the [`GraphKey`]. Used by
    /// prune's reverse mapping (link → object) — see
    /// [`Self::source_sri`] / [`Self::object_path`].
    pub graph_key_digest_hex: String,
    /// Canonical registry name of the package this link materializes.
    pub name: String,
    /// Exact resolved version of that package.
    pub version: String,
    /// SRI integrity string of the source tarball. Same value persisted
    /// in v1's `.integrity` file. Carries the reverse pointer to the
    /// content-addressable object.
    pub source_sri: String,
    /// Relative path from the v2 store root to the object directory
    /// (e.g. `objects/sha512-deadbeef.../`). Stored relative so the
    /// store is portable across `$LPM_HOME` overrides; absolute paths
    /// would lock the user to one cache location.
    pub object_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_digest: Option<String>,
    /// The entry's package directory is a symlink to a local folder (a
    /// workspace member) instead of files from a store object: no object
    /// backs it, so [`Self::object_path`] names none, and it has no
    /// dependency links, since the folder resolves its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub linked_directory: bool,
    /// The entry belongs to one project, whose tools may change the
    /// package's files or add others beside it, so its contents are not
    /// compared with the object.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unshared: bool,
    /// Sibling-dep symlink targets — the BFS edges prune walks.
    pub deps: Vec<LinkMetaDep>,
    /// Platform tuple frozen at materialization time. Lets prune detect
    /// "wrong-architecture leftovers" if a user's host changed (e.g.,
    /// re-imaged from arm64 → x64 with a shared `$HOME`).
    pub platform: Arc<LinkMetaPlatform>,
    /// First-write timestamp.
    pub created_at: Timestamp,
    /// Updated on every install that resolves to this graph-key.
    /// Drives `lpm cache prune --max-age <duration>` semantics.
    pub last_referenced_at: Timestamp,
    /// Optional embedded tree snapshot (replaces the separate
    /// `.lpm-tree-snapshot.json` file to halve per-link metadata writes and
    /// warm-reuse JSON reads while remaining backwards-compatible with legacy
    /// entries that store `.lpm-tree-snapshot.json` beside this file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tree_snapshot: Option<crate::v2::integrity::TreeSnapshot>,
}

impl LinkMeta {
    /// Construct a sidecar from the inputs known at populate time.
    ///
    /// Both timestamps default to the current UTC time; bump
    /// `last_referenced_at` separately on subsequent installs via
    /// [`Self::touch`].
    pub fn has_tree_snapshot(&self) -> bool {
        self.tree_snapshot.is_some()
    }

    pub fn new(
        graph_key: &GraphKey,
        source_sri: impl Into<String>,
        object_path: impl Into<String>,
        deps: Vec<LinkMetaDep>,
        platform: Arc<LinkMetaPlatform>,
    ) -> Self {
        let now = Timestamp::now();
        Self {
            schema: LINK_META_SCHEMA_VERSION,
            graph_key: graph_key.dir_name().to_owned(),
            graph_key_digest_hex: graph_key.digest_hex(),
            name: graph_key.name().to_string(),
            version: graph_key.version().to_string(),
            source_sri: source_sri.into(),
            object_path: object_path.into(),
            tree_digest: None,
            linked_directory: false,
            unshared: graph_key.is_unshared(),
            deps,
            platform,
            created_at: now,
            last_referenced_at: now,
            tree_snapshot: None,
        }
    }

    pub(crate) fn with_tree_digest(mut self, tree_digest: Option<String>) -> Self {
        self.tree_digest = tree_digest;
        self
    }

    pub(crate) fn with_tree_snapshot(
        mut self,
        tree_snapshot: Option<crate::v2::integrity::TreeSnapshot>,
    ) -> Self {
        self.tree_snapshot = tree_snapshot;
        self
    }

    pub(crate) fn set_tree_snapshot(
        &mut self,
        tree_snapshot: Option<crate::v2::integrity::TreeSnapshot>,
    ) {
        self.tree_snapshot = tree_snapshot;
    }

    /// Mark the sidecar as a linked directory's (see
    /// [`Self::linked_directory`]).
    pub(crate) fn for_linked_directory(mut self) -> Self {
        self.linked_directory = true;
        self
    }

    /// Update [`Self::last_referenced_at`] to the current UTC time.
    /// Called on every install that re-resolves to this graph-key so
    /// `lpm cache prune --max-age` distinguishes warm graph-keys from
    /// abandoned ones.
    pub fn touch(&mut self) {
        self.last_referenced_at = Timestamp::now();
    }

    /// Refresh the sidecar's "last touched" signal via one
    /// `utimes(2)` syscall, avoiding the read+modify+write+rename
    /// round-trip.
    ///
    /// The JSON's `last_referenced_at` field becomes a stale snapshot
    /// from initial population; prune reconciles it against file mtime
    /// via [`Self::effective_last_referenced_at`]. Older sidecars where
    /// the JSON field was rewritten on every touch still parse cleanly.
    ///
    /// Idempotent. A failed `set_modified` is non-fatal — a missed
    /// touch only widens prune's view of cold entries by one install
    /// cycle.
    pub fn touch_on_disk(sidecar_path: &Path) -> Result<(), LpmError> {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;

            let c_path = CString::new(sidecar_path.as_os_str().as_bytes()).map_err(|e| {
                LpmError::Store(format!(
                    "failed to update virtual-store link sidecar mtime at {}: {e}",
                    sidecar_path.display()
                ))
            })?;
            let times = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                },
            ];
            // SAFETY: `c_path` is a valid NUL-terminated string and `times` is a
            // valid two-element timespec array for the duration of the syscall.
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            Err(LpmError::Store(format!(
                "failed to update virtual-store link sidecar mtime at {}: {e}",
                sidecar_path.display()
            )))
        }
        #[cfg(not(unix))]
        {
            std::fs::set_times_nofollow(
                sidecar_path,
                std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()),
            )
            .map_err(|e| {
                LpmError::Store(format!(
                    "failed to update virtual-store link sidecar mtime at {}: {e}",
                    sidecar_path.display()
                ))
            })
        }
    }

    /// The touch-time signal prune actually consults.
    ///
    /// Returns `max(self.last_referenced_at, file_mtime(sidecar_path))`.
    /// File mtime is authoritative post-population; the JSON field is
    /// retained for compatibility with older sidecars and as a fallback
    /// when mtime is unreadable (permission/EIO) — that keeps prune
    /// from over-aggressively expiring entries.
    pub fn effective_last_referenced_at(&self, sidecar_path: &Path) -> Timestamp {
        match std::fs::metadata(sidecar_path).and_then(|m| m.modified()) {
            Ok(mtime) => {
                let mtime_utc: Timestamp = mtime.into();
                if mtime_utc > self.last_referenced_at {
                    mtime_utc
                } else {
                    self.last_referenced_at
                }
            }
            Err(_) => self.last_referenced_at,
        }
    }

    /// Read a sidecar from `<link_dir>/.lpm-link-meta.json`.
    ///
    /// Returns [`LpmError::Store`] on missing-file / malformed JSON /
    /// unknown-schema / over-cap size. The unknown-schema path is the
    /// load-bearing safety: a future lpm reading a sidecar from an
    /// even-newer build must NOT trust unknown fields.
    ///
    /// Also validates that `name` is safe to use as a `Path::join`
    /// segment (L55). Consumers do `link_dir.join("node_modules").join(&meta.name)`
    /// without further checks; a tampered sidecar with `name = "../../etc"`
    /// or `name = "/etc/passwd"` would resolve outside the link directory.
    ///
    /// Sidecar reads are capped at [`LINK_META_MAX_BYTES`] via a
    /// metadata-first check, so an oversized file planted by a hostile
    /// same-user writer can't force the prune/doctor/store diagnostic
    /// walk to allocate megabytes before bailing.
    pub fn read_from(link_dir: &Path) -> Result<Self, LpmError> {
        Self::read_from_with_mtime(link_dir).map(|(meta, _)| meta)
    }

    /// Read ONLY a per-entry `<link_dir>/.lpm-link-meta.json` sidecar if
    /// present, without consulting `.store-index`. Returns `Ok(None)` solely
    /// when the sidecar file does not exist (`NotFound`), and returns `Err`
    /// (failing closed) when the sidecar exists but is malformed, unreadable,
    /// over-cap, a symlink, or uses an unsupported schema.
    pub fn read_sidecar_if_present(link_dir: &Path) -> Result<Option<Self>, LpmError> {
        let path = link_dir.join(LINK_META_FILENAME);
        let (bytes, metadata) = match lpm_common::read_text_file_capped_nofollow_with_metadata(
            &path,
            LINK_META_MAX_BYTES,
        ) {
            Ok(read) => read,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(map_link_meta_read_error(&path, error)),
        };
        Self::parse_and_validate(&path, &bytes, metadata.modified().ok())
            .map(|(meta, _)| Some(meta))
    }

    /// Read a sidecar and return the file's mtime from the same descriptor.
    pub(crate) fn read_from_with_mtime(
        link_dir: &Path,
    ) -> Result<(Self, Option<std::time::SystemTime>), LpmError> {
        let path = link_dir.join(LINK_META_FILENAME);
        let (bytes, metadata) = match lpm_common::read_text_file_capped_nofollow_with_metadata(
            &path,
            LINK_META_MAX_BYTES,
        ) {
            Ok(read) => read,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                if let Some(found) = ProjectStoreIndex::lookup_for_link_dir(link_dir) {
                    return Ok(found);
                }
                return Err(map_link_meta_read_error(
                    &path,
                    lpm_common::BoundedReadError::NotFound { path: path.clone() },
                ));
            }
            Err(error) => return Err(map_link_meta_read_error(&path, error)),
        };
        Self::parse_and_validate(&path, &bytes, metadata.modified().ok())
    }

    /// Read a sidecar and mtime if the sidecar file exists, returning `Ok(None)`
    /// on missing entry without extra stat probes.
    pub(crate) fn read_from_with_mtime_if_present(
        link_dir: &Path,
    ) -> Result<Option<(Self, Option<std::time::SystemTime>)>, LpmError> {
        let path = link_dir.join(LINK_META_FILENAME);
        let (bytes, metadata) = match lpm_common::read_text_file_capped_nofollow_with_metadata(
            &path,
            LINK_META_MAX_BYTES,
        ) {
            Ok(read) => read,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(ProjectStoreIndex::lookup_for_link_dir(link_dir));
            }
            Err(lpm_common::BoundedReadError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotADirectory
                    && link_dir.symlink_metadata().is_ok_and(|meta| meta.is_file()) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(map_link_meta_read_error(&path, error)),
        };
        Self::parse_and_validate(&path, &bytes, metadata.modified().ok()).map(Some)
    }

    fn validate_in_place(&mut self, path: &Path) -> Result<(), LpmError> {
        if self.schema != LINK_META_SCHEMA_VERSION && self.schema != LINK_META_LEGACY_SCHEMA_VERSION
        {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has unsupported schema {} (expected {} or {})",
                path.display(),
                self.schema,
                LINK_META_LEGACY_SCHEMA_VERSION,
                LINK_META_SCHEMA_VERSION
            )));
        }
        if self.schema == LINK_META_LEGACY_SCHEMA_VERSION && self.tree_snapshot.is_some() {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} carries an embedded tree snapshot under legacy schema {}",
                path.display(),
                LINK_META_LEGACY_SCHEMA_VERSION
            )));
        }
        if let Err(why) = validate_name_for_path_join(&self.name) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has unsafe name {:?}: {why}",
                path.display(),
                self.name
            )));
        }
        if !is_lower_hex_digest(&self.graph_key_digest_hex) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has invalid graph-key digest",
                path.display()
            )));
        }
        if self
            .tree_digest
            .as_deref()
            .is_some_and(|digest| !is_lower_hex_digest(digest))
        {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has invalid CAS tree digest",
                path.display()
            )));
        }
        if self.linked_directory && (!self.deps.is_empty() || self.tree_digest.is_some()) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} records stored content for a linked directory",
                path.display()
            )));
        }
        if self
            .tree_snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.is_valid())
        {
            self.tree_snapshot = None;
        }
        Ok(())
    }

    fn parse_and_validate(
        path: &Path,
        bytes: &str,
        mtime: Option<std::time::SystemTime>,
    ) -> Result<(Self, Option<std::time::SystemTime>), LpmError> {
        let mut parsed: LinkMeta = serde_json::from_str(bytes).map_err(|e| {
            LpmError::Store(format!(
                "malformed virtual-store link sidecar at {}: {e}",
                path.display()
            ))
        })?;
        parsed.validate_in_place(path)?;
        Ok((parsed, mtime))
    }

    /// Serialize and atomically write to `<link_dir>/.lpm-link-meta.json`.
    ///
    /// The write uses an exclusively created same-directory staging file
    /// and atomic replacement. Concurrent installs pointing at the same
    /// graph-key see either the old payload or the new payload, never a
    /// half-written one.
    ///
    /// Use [`Self::write_to_unpublished`] when the caller already holds an
    /// unpublished staging directory (e.g. cold population): the outer
    /// atomic rename of the staging dir provides the visibility boundary,
    /// so an inner atomic file replacement is pure overhead.
    pub fn write_to(&self, link_dir: &Path) -> Result<PathBuf, LpmError> {
        let final_path = link_dir.join(LINK_META_FILENAME);

        let bytes = serde_json::to_vec(self).map_err(|e| {
            LpmError::Store(format!(
                "failed to serialize virtual-store link sidecar: {e}"
            ))
        })?;

        lpm_common::write_file_atomic(&final_path, &bytes).map_err(|e| {
            LpmError::Store(format!(
                "failed to atomically install virtual-store link sidecar at {}: {e}",
                final_path.display()
            ))
        })?;

        Ok(final_path)
    }

    /// Write the sidecar directly into a directory that is NOT yet
    /// observable to other processes. Skips the inner tmp+rename used by
    /// [`Self::write_to`].
    ///
    /// Atomicity invariant: the caller MUST be writing into a staging dir
    /// that will be published via a single atomic rename later (e.g.
    /// `populate_link_entry`'s `links/<key>.tmp.<pid>.<tid>/` →
    /// `links/<key>/`). Under that contract, no observer can ever see the
    /// half-written sidecar — the outer rename is the visibility
    /// boundary, so the inner tmp+rename is dead syscalls.
    ///
    /// Eliminates ~35 % of cold-install rename syscalls (one per link
    /// entry × hundreds of packages).
    pub fn write_to_unpublished(&self, staging_dir: &Path) -> Result<PathBuf, LpmError> {
        let final_path = staging_dir.join(LINK_META_FILENAME);
        let bytes = serde_json::to_vec(self).map_err(|e| {
            LpmError::Store(format!(
                "failed to serialize virtual-store link sidecar: {e}"
            ))
        })?;
        std::fs::write(&final_path, &bytes).map_err(|e| {
            LpmError::Store(format!(
                "failed to write virtual-store link sidecar at {}: {e}",
                final_path.display()
            ))
        })?;
        Ok(final_path)
    }

    /// Serialize and write this sidecar to `dir`, guaranteeing the sidecar
    /// never exceeds [`LINK_META_MAX_BYTES`].
    ///
    /// When `self.tree_snapshot` is `Some` and the combined payload would
    /// exceed [`LINK_META_MAX_BYTES`], strips `tree_snapshot` from the sidecar,
    /// writes the sidecar without it, and writes the snapshot to the standalone
    /// `.lpm-tree-snapshot.json` file instead. Returns `Ok(true)` when the
    /// snapshot was embedded inside `.lpm-link-meta.json`, or `Ok(false)` when
    /// no snapshot was embedded (either absent or written standalone).
    pub(crate) fn write_to_with_snapshot_fallback(
        &mut self,
        dir: &Path,
        unpublished: bool,
    ) -> Result<bool, LpmError> {
        let mut bytes = serde_json::to_vec(self).map_err(|e| {
            LpmError::Store(format!(
                "failed to serialize virtual-store link sidecar: {e}"
            ))
        })?;
        let mut fallback_snapshot = None;
        if bytes.len() as u64 > LINK_META_MAX_BYTES && self.tree_snapshot.is_some() {
            fallback_snapshot = self.tree_snapshot.take();
            bytes = serde_json::to_vec(self).map_err(|e| {
                LpmError::Store(format!(
                    "failed to serialize virtual-store link sidecar: {e}"
                ))
            })?;
        }
        let final_path = dir.join(LINK_META_FILENAME);
        if unpublished {
            std::fs::write(&final_path, &bytes).map_err(|e| {
                LpmError::Store(format!(
                    "failed to write virtual-store link sidecar at {}: {e}",
                    final_path.display()
                ))
            })?;
        } else {
            lpm_common::write_file_atomic(&final_path, &bytes).map_err(|e| {
                LpmError::Store(format!(
                    "failed to atomically install virtual-store link sidecar at {}: {e}",
                    final_path.display()
                ))
            })?;
        }
        if let Some(snapshot) = fallback_snapshot {
            crate::v2::integrity::write_tree_snapshot_value(dir, &snapshot, unpublished)?;
            return Ok(false);
        }
        Ok(self.tree_snapshot.is_some())
    }
}

/// Consolidated metadata index for a project-local virtual store
/// (`<project>/node_modules/.lpm/.store-index`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectStoreIndex {
    pub schema: u32,
    pub entries: HashMap<String, LinkMeta>,
}

impl Default for ProjectStoreIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoreIndexFileStamp {
    write_gen: u64,
    #[cfg(unix)]
    len: u64,
    #[cfg(unix)]
    mtime_ns: Option<i128>,
    #[cfg(unix)]
    ctime_ns: Option<i128>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    windows: lpm_common::WindowsFileStamp,
    #[cfg(not(any(unix, windows)))]
    len: u64,
    #[cfg(not(any(unix, windows)))]
    mtime_ns: Option<i128>,
}

impl StoreIndexFileStamp {
    #[cfg(unix)]
    fn from_unix_metadata(write_gen: u64, meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let mtime_ns =
            meta.modified()
                .ok()
                .map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
                    Ok(d) => d.as_nanos() as i128,
                    Err(e) => -(e.duration().as_nanos() as i128),
                });
        let ctime_ns = Some(
            i128::from(meta.ctime())
                .saturating_mul(1_000_000_000)
                .saturating_add(i128::from(meta.ctime_nsec())),
        );
        Self {
            write_gen,
            len: meta.len(),
            mtime_ns,
            ctime_ns,
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    #[cfg(windows)]
    fn from_windows_stamp(write_gen: u64, windows: lpm_common::WindowsFileStamp) -> Self {
        Self { write_gen, windows }
    }

    #[cfg(not(any(unix, windows)))]
    fn from_metadata(write_gen: u64, meta: &std::fs::Metadata) -> Self {
        let mtime_ns =
            meta.modified()
                .ok()
                .map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
                    Ok(d) => d.as_nanos() as i128,
                    Err(e) => -(e.duration().as_nanos() as i128),
                });
        Self {
            write_gen,
            len: meta.len(),
            mtime_ns,
        }
    }

    fn probe_path(write_gen: u64, path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let meta = path.symlink_metadata().ok()?;
            if !meta.is_file() || is_symlink_or_junction(&meta) {
                return None;
            }
            Some(Self::from_unix_metadata(write_gen, &meta))
        }
        #[cfg(windows)]
        {
            let stamp = lpm_common::windows_regular_file_stamp_from_path(path)?;
            Some(Self::from_windows_stamp(write_gen, stamp))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let meta = path.symlink_metadata().ok()?;
            if !meta.is_file() || is_symlink_or_junction(&meta) {
                return None;
            }
            Some(Self::from_metadata(write_gen, &meta))
        }
    }
}

struct CachedStoreIndex {
    store_root: PathBuf,
    stamp: StoreIndexFileStamp,
    mtime: Option<std::time::SystemTime>,
    /// `Some(index)` for valid cached parses; `None` caches corrupt/invalid
    /// `.store-index` files under the same `(store_root, stamp)` so callers do
    /// not re-parse a broken file on every package lookup.
    index: Option<Arc<ProjectStoreIndex>>,
}

static STORE_INDEX_WRITE_GEN: AtomicU64 = AtomicU64::new(1);

fn store_index_read_cache() -> &'static Mutex<Vec<CachedStoreIndex>> {
    static CACHE: OnceLock<Mutex<Vec<CachedStoreIndex>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn store_index_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Thread-safe pending batch of `LinkMeta` updates destined for a project-local
/// virtual store's `.store-index`.
///
/// Serializes flushes behind `flush_lock` and retains pending entries in memory
/// until `ProjectStoreIndex::merge_and_write` succeeds, preventing a visibility
/// hole between concurrent flushers and preserving unflushed entries on error.
#[derive(Debug, Default)]
pub struct PendingStoreIndex {
    entries: Mutex<HashMap<String, Arc<LinkMeta>>>,
    flush_lock: Mutex<()>,
}

impl PendingStoreIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, key_dir: String, meta: LinkMeta) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key_dir, Arc::new(meta));
    }

    pub fn get_cloned(&self, key_dir: &str) -> Option<LinkMeta> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key_dir)
            .map(|meta| (**meta).clone())
    }

    pub fn flush_to(&self, store_root: &Path) -> Result<(), LpmError> {
        let _flush_guard = self
            .flush_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let snapshot: HashMap<String, Arc<LinkMeta>> = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if snapshot.is_empty() {
            return Ok(());
        }
        ProjectStoreIndex::merge_and_write_with_max_bytes_ref(
            store_root,
            &snapshot,
            None,
            PROJECT_STORE_INDEX_MAX_BYTES,
        )?;
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (key_dir, flushed_meta) in snapshot {
            if guard.get(&key_dir).is_some_and(|current| {
                Arc::ptr_eq(current, &flushed_meta) || **current == *flushed_meta
            }) {
                guard.remove(&key_dir);
            }
        }
        Ok(())
    }
}

enum StoreIndexReadError {
    Malformed(LpmError),
    UnsupportedSchema(LpmError),
    TooLarge(LpmError),
    Fatal(LpmError),
}

impl StoreIndexReadError {
    fn into_lpm_error(self) -> LpmError {
        match self {
            Self::Malformed(e)
            | Self::UnsupportedSchema(e)
            | Self::TooLarge(e)
            | Self::Fatal(e) => e,
        }
    }

    fn is_deterministic_for_stamp(&self) -> bool {
        matches!(
            self,
            Self::Malformed(_) | Self::UnsupportedSchema(_) | Self::TooLarge(_)
        )
    }
}

#[derive(Deserialize)]
struct StoreIndexSchemaHeader {
    schema: u32,
}

#[derive(Deserialize)]
struct CompactStoreIndex {
    schema: u32,
    #[serde(default)]
    platform: Option<LinkMetaPlatform>,
    #[serde(default)]
    entries: HashMap<String, CompactLinkMetaEntry>,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct LegacyStoreIndex {
    #[cfg(test)]
    schema: u32,
    #[serde(default)]
    entries: HashMap<String, LinkMeta>,
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
struct CompactStoreIndexRef<'a, V: std::borrow::Borrow<LinkMeta>> {
    schema: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<&'a LinkMetaPlatform>,
    entries: CompactEntriesSerializer<'a, V>,
}

struct CompactEntriesSerializer<'a, V: std::borrow::Borrow<LinkMeta>> {
    base: &'a HashMap<String, LinkMeta>,
    upserts: &'a HashMap<String, V>,
    retain_keys: Option<&'a HashSet<&'a str>>,
    shared_platform: Option<&'a LinkMetaPlatform>,
}

impl<V: std::borrow::Borrow<LinkMeta>> serde::Serialize for CompactEntriesSerializer<'_, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        for (key_dir, meta) in self.base {
            if self.upserts.contains_key(key_dir) {
                continue;
            }
            if let Some(active) = self.retain_keys
                && !active.contains(key_dir.as_str())
            {
                continue;
            }
            map.serialize_entry(
                key_dir,
                &CompactLinkMetaEntryRef::from_meta(meta, self.shared_platform),
            )?;
        }
        for (key_dir, meta) in self.upserts {
            if let Some(active) = self.retain_keys
                && !active.contains(key_dir.as_str())
            {
                continue;
            }
            map.serialize_entry(
                key_dir,
                &CompactLinkMetaEntryRef::from_meta(meta.borrow(), self.shared_platform),
            )?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct CompactLinkMetaEntryRef<'a> {
    g: &'a str,
    n: &'a str,
    v: &'a str,
    s: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    o: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    op: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    td: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ld: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    u: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    d: Vec<(&'a str, &'a str, &'a str, &'a str)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p: Option<&'a LinkMetaPlatform>,
    c: &'a Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    r: Option<&'a Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ts: Option<&'a crate::v2::integrity::TreeSnapshot>,
}

impl<'a> CompactLinkMetaEntryRef<'a> {
    fn from_meta(meta: &'a LinkMeta, shared_platform: Option<&'a LinkMetaPlatform>) -> Self {
        let (o, op) = if let Some(stripped) = meta.object_path.strip_prefix("objects/") {
            let derived = !meta.linked_directory
                && crate::v2::store::sri_to_segment(&meta.source_sri)
                    .is_ok_and(|segment| segment == stripped);
            if derived {
                (None, None)
            } else {
                (Some(stripped), None)
            }
        } else if meta.object_path.is_empty() {
            (None, None)
        } else {
            (None, Some(meta.object_path.as_str()))
        };
        let d = meta
            .deps
            .iter()
            .map(|dep| {
                (
                    dep.local.as_str(),
                    dep.target_graph_key.as_str(),
                    dep.target_name.as_str(),
                    dep.target_version.as_str(),
                )
            })
            .collect();
        let p = match shared_platform {
            Some(shared) if meta.platform.as_ref() == shared => None,
            _ => Some(meta.platform.as_ref()),
        };
        let r = (meta.last_referenced_at != meta.created_at).then_some(&meta.last_referenced_at);
        Self {
            g: &meta.graph_key_digest_hex,
            n: &meta.name,
            v: &meta.version,
            s: &meta.source_sri,
            o,
            op,
            td: meta.tree_digest.as_deref(),
            ld: meta.linked_directory,
            u: meta.unshared,
            d,
            p,
            c: &meta.created_at,
            r,
            ts: meta.tree_snapshot.as_ref(),
        }
    }
}

#[derive(Deserialize)]
struct CompactLinkMetaEntry {
    g: String,
    n: String,
    v: String,
    s: String,
    #[serde(default)]
    o: Option<String>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    td: Option<String>,
    #[serde(default)]
    ld: bool,
    #[serde(default)]
    u: bool,
    #[serde(default)]
    d: Vec<(String, String, String, String)>,
    #[serde(default)]
    p: Option<LinkMetaPlatform>,
    c: Timestamp,
    #[serde(default)]
    r: Option<Timestamp>,
    #[serde(default)]
    ts: Option<crate::v2::integrity::TreeSnapshot>,
}

impl CompactLinkMetaEntry {
    fn into_link_meta(
        self,
        key_dir: String,
        shared_platform: Option<&Arc<LinkMetaPlatform>>,
        schema: u32,
        index_path: &Path,
    ) -> Result<LinkMeta, StoreIndexReadError> {
        let platform = match self.p {
            Some(p) => Arc::new(p),
            None => match shared_platform {
                Some(shared) => Arc::clone(shared),
                None => {
                    return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                        "malformed project virtual-store index at {}: entry '{}' is missing platform metadata",
                        index_path.display(),
                        key_dir
                    ))));
                }
            },
        };
        let object_path = match (self.o, self.op) {
            (Some(seg), None) if !seg.trim().is_empty() => format!("objects/{seg}"),
            (None, Some(full)) if !full.trim().is_empty() => full,
            (None, None) if self.ld => String::new(),
            (None, None) if schema >= PROJECT_STORE_INDEX_SCHEMA_VERSION => {
                let seg = crate::v2::store::sri_to_segment(&self.s).map_err(|_| {
                    StoreIndexReadError::Malformed(LpmError::Store(format!(
                        "malformed project virtual-store index at {}: entry '{}' is missing object_path",
                        index_path.display(),
                        key_dir
                    )))
                })?;
                format!("objects/{seg}")
            }
            (Some(_), Some(_)) => {
                return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                    "malformed project virtual-store index at {}: entry '{}' specifies both 'o' and 'op'",
                    index_path.display(),
                    key_dir
                ))));
            }
            _ => {
                return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                    "malformed project virtual-store index at {}: entry '{}' is missing object_path",
                    index_path.display(),
                    key_dir
                ))));
            }
        };
        let deps = self
            .d
            .into_iter()
            .map(
                |(local, target_graph_key, target_name, target_version)| LinkMetaDep {
                    local,
                    target_graph_key,
                    target_name,
                    target_version,
                },
            )
            .collect();
        let last_referenced_at = self.r.unwrap_or(self.c);
        Ok(LinkMeta {
            schema: LINK_META_SCHEMA_VERSION,
            graph_key: key_dir,
            graph_key_digest_hex: self.g,
            name: self.n,
            version: self.v,
            source_sri: self.s,
            object_path,
            tree_digest: self.td,
            linked_directory: self.ld,
            unshared: self.u,
            deps,
            platform,
            created_at: self.c,
            last_referenced_at,
            tree_snapshot: self.ts,
        })
    }
}

struct CappedBufWriter<W: std::io::Write> {
    inner: std::io::BufWriter<W>,
    written: u64,
    max_bytes: u64,
    exceeded: bool,
}

impl<W: std::io::Write> CappedBufWriter<W> {
    fn new(writer: W, max_bytes: u64) -> Self {
        Self {
            inner: std::io::BufWriter::with_capacity(64 * 1024, writer),
            written: 0,
            max_bytes,
            exceeded: false,
        }
    }

    fn finish(mut self) -> std::io::Result<u64> {
        use std::io::Write as _;
        self.inner.flush()?;
        Ok(self.written)
    }
}

impl<W: std::io::Write> std::io::Write for CappedBufWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            self.written = next;
            self.exceeded = true;
            return Err(std::io::Error::other("store index exceeded max_bytes cap"));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

enum StreamWriteOutcome {
    Written,
    ExceededCap(u64),
}

fn stream_compact_store_index<V: std::borrow::Borrow<LinkMeta>>(
    final_path: &Path,
    base: &HashMap<String, LinkMeta>,
    upserts: &HashMap<String, V>,
    retain_keys: Option<&HashSet<&str>>,
    max_bytes: u64,
) -> Result<StreamWriteOutcome, LpmError> {
    let shared_platform = upserts
        .values()
        .next()
        .map(std::borrow::Borrow::borrow)
        .or_else(|| base.values().next())
        .map(|meta| meta.platform.as_ref());
    let wire = CompactStoreIndexRef {
        schema: PROJECT_STORE_INDEX_SCHEMA_VERSION,
        platform: shared_platform,
        entries: CompactEntriesSerializer {
            base,
            upserts,
            retain_keys,
            shared_platform,
        },
    };
    let mut cap_exceeded = false;
    let mut written_bytes = 0u64;
    let res = lpm_common::atomic_write::write_file_atomic_with(
        final_path,
        lpm_common::atomic_write::AtomicWriteOptions::new(),
        |file| -> Result<(), std::io::Error> {
            let mut capped = CappedBufWriter::new(file, max_bytes);
            if let Err(err) = serde_json::to_writer(&mut capped, &wire) {
                if capped.exceeded {
                    cap_exceeded = true;
                    written_bytes = capped.written;
                    return Err(std::io::Error::other("store index exceeded max_bytes cap"));
                }
                return Err(std::io::Error::other(format!(
                    "failed to serialize project virtual-store index: {err}"
                )));
            }
            written_bytes = capped.finish()?;
            Ok(())
        },
    );
    match res {
        Ok(()) => Ok(StreamWriteOutcome::Written),
        Err(_) if cap_exceeded => Ok(StreamWriteOutcome::ExceededCap(written_bytes)),
        Err(e) => Err(LpmError::Store(format!(
            "failed to atomically write project virtual-store index at {}: {e}",
            final_path.display()
        ))),
    }
}

impl ProjectStoreIndex {
    pub fn new() -> Self {
        Self {
            schema: PROJECT_STORE_INDEX_SCHEMA_VERSION,
            entries: HashMap::new(),
        }
    }

    pub fn get(&self, key_dir: &str) -> Option<&LinkMeta> {
        self.entries.get(key_dir)
    }

    pub fn insert(&mut self, key_dir: String, meta: LinkMeta) {
        self.entries.insert(key_dir, meta);
    }

    pub fn retain_keys(&mut self, active: &HashSet<&str>) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|key_dir, _| active.contains(key_dir.as_str()));
        self.entries.len() != before
    }

    /// Read and validate `<store_root>/.store-index`. Returns `Ok(None)` when
    /// the index file does not exist or `store_root` is not a real directory.
    pub fn read_from(store_root: &Path) -> Result<Option<Self>, LpmError> {
        let write_gen = STORE_INDEX_WRITE_GEN.load(Ordering::Acquire);
        Self::read_from_with_stamp(store_root, write_gen)
            .map(|opt| opt.map(|(index, _, _)| index))
            .map_err(StoreIndexReadError::into_lpm_error)
    }

    fn read_from_with_stamp(
        store_root: &Path,
        write_gen: u64,
    ) -> Result<
        Option<(Self, Option<std::time::SystemTime>, StoreIndexFileStamp)>,
        StoreIndexReadError,
    > {
        let root_meta = match store_root.symlink_metadata() {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(StoreIndexReadError::Fatal(LpmError::Store(format!(
                    "failed to inspect project virtual-store root {}: {err}",
                    store_root.display()
                ))));
            }
        };
        if !root_meta.is_dir() || is_symlink_or_junction(&root_meta) {
            return Ok(None);
        }
        let path = store_root.join(PROJECT_STORE_INDEX_FILENAME);
        let classify_read_err = |error: lpm_common::BoundedReadError| -> StoreIndexReadError {
            let msg = format!(
                "failed to read project virtual-store index at {}: {error}",
                path.display()
            );
            match error {
                lpm_common::BoundedReadError::InvalidUtf8 { .. } => {
                    StoreIndexReadError::Malformed(LpmError::Store(msg))
                }
                lpm_common::BoundedReadError::TooLarge { .. } => {
                    StoreIndexReadError::TooLarge(LpmError::Store(msg))
                }
                _ => StoreIndexReadError::Fatal(LpmError::Store(msg)),
            }
        };
        #[cfg(windows)]
        let (bytes, mtime, stamp) =
            match lpm_common::read_text_file_capped_nofollow_with_windows_stamp(
                &path,
                PROJECT_STORE_INDEX_MAX_BYTES,
            ) {
                Ok((bytes, win_stamp)) => {
                    let mtime = std::time::UNIX_EPOCH
                        .checked_add(std::time::Duration::from_nanos(win_stamp.mtime_ns));
                    (
                        bytes,
                        mtime,
                        StoreIndexFileStamp::from_windows_stamp(write_gen, win_stamp),
                    )
                }
                Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
                Err(error) => return Err(classify_read_err(error)),
            };
        #[cfg(not(windows))]
        let (bytes, mtime, stamp) = match lpm_common::read_text_file_capped_nofollow_with_metadata(
            &path,
            PROJECT_STORE_INDEX_MAX_BYTES,
        ) {
            Ok((bytes, metadata)) => {
                #[cfg(unix)]
                let stamp = StoreIndexFileStamp::from_unix_metadata(write_gen, &metadata);
                #[cfg(not(unix))]
                let stamp = StoreIndexFileStamp::from_metadata(write_gen, &metadata);
                (bytes, metadata.modified().ok(), stamp)
            }
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(classify_read_err(error)),
        };
        // Parse the current compact schema-2 layout in a single JSON pass on
        // the happy path; only fall back to probing `StoreIndexSchemaHeader`
        // when the file is schema-1 legacy, an unsupported future schema, or
        // malformed.
        let (schema, raw_entries): (u32, HashMap<String, LinkMeta>) = match serde_json::from_str::<
            CompactStoreIndex,
        >(&bytes)
        {
            Ok(compact)
                if matches!(
                    compact.schema,
                    PROJECT_STORE_INDEX_V2_SCHEMA_VERSION | PROJECT_STORE_INDEX_SCHEMA_VERSION
                ) =>
            {
                let shared_platform = compact.platform.map(Arc::new);
                let mut decoded = HashMap::with_capacity(compact.entries.len());
                for (key_dir, entry) in compact.entries {
                    let meta = entry.into_link_meta(
                        key_dir.clone(),
                        shared_platform.as_ref(),
                        compact.schema,
                        &path,
                    )?;
                    decoded.insert(key_dir, meta);
                }
                (compact.schema, decoded)
            }
            Ok(compact) if compact.schema == PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION => {
                let parsed: LegacyStoreIndex = serde_json::from_str(&bytes).map_err(|e| {
                    StoreIndexReadError::Malformed(LpmError::Store(format!(
                        "malformed project virtual-store index at {}: {e}",
                        path.display()
                    )))
                })?;
                (PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION, parsed.entries)
            }
            Ok(compact) => {
                return Err(StoreIndexReadError::UnsupportedSchema(LpmError::Store(
                    format!(
                        "project virtual-store index at {} has unsupported schema {} (expected {}, {}, or {}); remove node_modules/.lpm to rebuild",
                        path.display(),
                        compact.schema,
                        PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION,
                        PROJECT_STORE_INDEX_V2_SCHEMA_VERSION,
                        PROJECT_STORE_INDEX_SCHEMA_VERSION
                    ),
                )));
            }
            Err(compact_err) => {
                let header =
                    serde_json::from_str::<StoreIndexSchemaHeader>(&bytes).map_err(|_| {
                        StoreIndexReadError::Malformed(LpmError::Store(format!(
                            "malformed project virtual-store index at {}: {compact_err}",
                            path.display()
                        )))
                    })?;
                match header.schema {
                    PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION => {
                        let parsed: LegacyStoreIndex =
                            serde_json::from_str(&bytes).map_err(|e| {
                                StoreIndexReadError::Malformed(LpmError::Store(format!(
                                    "malformed project virtual-store index at {}: {e}",
                                    path.display()
                                )))
                            })?;
                        (PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION, parsed.entries)
                    }
                    PROJECT_STORE_INDEX_V2_SCHEMA_VERSION | PROJECT_STORE_INDEX_SCHEMA_VERSION => {
                        return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                            "malformed project virtual-store index at {}: {compact_err}",
                            path.display()
                        ))));
                    }
                    other => {
                        return Err(StoreIndexReadError::UnsupportedSchema(LpmError::Store(
                            format!(
                                "project virtual-store index at {} has unsupported schema {} (expected {}, {}, or {}); remove node_modules/.lpm to rebuild",
                                path.display(),
                                other,
                                PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION,
                                PROJECT_STORE_INDEX_V2_SCHEMA_VERSION,
                                PROJECT_STORE_INDEX_SCHEMA_VERSION
                            ),
                        )));
                    }
                }
            }
        };
        let mut valid_entries = HashMap::with_capacity(raw_entries.len());
        for (key_dir, mut meta) in raw_entries {
            if meta.graph_key != key_dir {
                return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                    "malformed project virtual-store index at {}: entry '{}' has mismatched graph_key '{}'",
                    path.display(),
                    key_dir,
                    meta.graph_key
                ))));
            }
            meta.validate_in_place(&path)
                .map_err(StoreIndexReadError::Malformed)?;
            if !meta.linked_directory && meta.object_path.trim().is_empty() {
                return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                    "malformed project virtual-store index at {}: entry '{}' has empty object_path",
                    path.display(),
                    key_dir
                ))));
            }
            if !GraphKey::matches_canonical_dir_name_from_hex(
                &key_dir,
                &meta.name,
                &meta.version,
                &meta.graph_key_digest_hex,
            ) {
                let Some(expected_dir_name) = GraphKey::canonical_dir_name_from_hex(
                    &meta.name,
                    &meta.version,
                    &meta.graph_key_digest_hex,
                ) else {
                    return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                        "malformed project virtual-store index at {}: entry '{}' has invalid graph identity",
                        path.display(),
                        key_dir
                    ))));
                };
                return Err(StoreIndexReadError::Malformed(LpmError::Store(format!(
                    "malformed project virtual-store index at {}: entry '{}' does not match canonical dir '{}'",
                    path.display(),
                    key_dir,
                    expected_dir_name
                ))));
            }
            valid_entries.insert(key_dir, meta);
        }
        Ok(Some((
            Self {
                schema,
                entries: valid_entries,
            },
            mtime,
            stamp,
        )))
    }

    /// Atomically persist `<store_root>/.store-index`.
    pub fn write_to(&self, store_root: &Path) -> Result<PathBuf, LpmError> {
        self.write_to_with_max_bytes(store_root, PROJECT_STORE_INDEX_MAX_BYTES)
    }

    fn write_to_with_max_bytes(
        &self,
        store_root: &Path,
        max_bytes: u64,
    ) -> Result<PathBuf, LpmError> {
        let root_meta = store_root.symlink_metadata().map_err(|e| {
            LpmError::Store(format!(
                "failed to inspect project virtual-store root {}: {e}",
                store_root.display()
            ))
        })?;
        if !root_meta.is_dir() || is_symlink_or_junction(&root_meta) {
            return Err(LpmError::Store(format!(
                "refusing to write project virtual-store index into non-directory or symlink {}",
                store_root.display()
            )));
        }
        let final_path = store_root.join(PROJECT_STORE_INDEX_FILENAME);
        let empty: HashMap<String, LinkMeta> = HashMap::new();
        match stream_compact_store_index(&final_path, &self.entries, &empty, None, max_bytes)? {
            StreamWriteOutcome::Written => {
                STORE_INDEX_WRITE_GEN.fetch_add(1, Ordering::AcqRel);
                Ok(final_path)
            }
            StreamWriteOutcome::ExceededCap(written) => Err(LpmError::Store(format!(
                "project virtual-store index at {} would exceed {} byte cap (>={} bytes)",
                final_path.display(),
                max_bytes,
                written
            ))),
        }
    }

    /// Atomically read-merge-write `<store_root>/.store-index`, upserting
    /// `upserts` and optionally pruning keys absent from `retain_keys`.
    /// No-ops cleanly without disk writes when `upserts` is empty and no keys
    /// are removed. If the merged index would exceed `PROJECT_STORE_INDEX_MAX_BYTES`,
    /// falls back to writing per-entry `.lpm-link-meta.json` sidecars for the
    /// upserted entries instead of publishing an unreadable oversized index.
    pub fn merge_and_write(
        store_root: &Path,
        upserts: HashMap<String, LinkMeta>,
        retain_keys: Option<&HashSet<&str>>,
    ) -> Result<(), LpmError> {
        Self::merge_and_write_ref(store_root, &upserts, retain_keys)
    }

    pub fn merge_and_write_ref(
        store_root: &Path,
        upserts: &HashMap<String, LinkMeta>,
        retain_keys: Option<&HashSet<&str>>,
    ) -> Result<(), LpmError> {
        Self::merge_and_write_with_max_bytes_ref(
            store_root,
            upserts,
            retain_keys,
            PROJECT_STORE_INDEX_MAX_BYTES,
        )
    }

    #[cfg(test)]
    fn merge_and_write_with_max_bytes(
        store_root: &Path,
        upserts: HashMap<String, LinkMeta>,
        retain_keys: Option<&HashSet<&str>>,
        max_bytes: u64,
    ) -> Result<(), LpmError> {
        Self::merge_and_write_with_max_bytes_ref(store_root, &upserts, retain_keys, max_bytes)
    }

    fn merge_and_write_with_max_bytes_ref<V: std::borrow::Borrow<LinkMeta>>(
        store_root: &Path,
        upserts: &HashMap<String, V>,
        retain_keys: Option<&HashSet<&str>>,
        max_bytes: u64,
    ) -> Result<(), LpmError> {
        if upserts.is_empty() && retain_keys.is_none() {
            return Ok(());
        }
        let root_meta = match store_root.symlink_metadata() {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && upserts.is_empty() => {
                return Ok(());
            }
            Err(err) => {
                return Err(LpmError::Store(format!(
                    "failed to inspect project virtual-store root {}: {err}",
                    store_root.display()
                )));
            }
        };
        if !root_meta.is_dir() || is_symlink_or_junction(&root_meta) {
            return Err(LpmError::Store(format!(
                "refusing to update project virtual-store index in non-directory or symlink {}",
                store_root.display()
            )));
        }
        let _guard = store_index_write_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file_lock = lpm_common::acquire_single_file_exclusive_lock(
            store_root.join(PROJECT_STORE_INDEX_LOCK_FILENAME),
        )?;
        let write_gen = STORE_INDEX_WRITE_GEN.load(Ordering::Acquire);
        let (existing_opt, healed_malformed) =
            match Self::read_from_with_stamp(store_root, write_gen) {
                Ok(opt) => (opt.map(|(index, _, _)| index), false),
                Err(StoreIndexReadError::Malformed(err)) => {
                    // Self-heal a truncated/corrupt regular `.store-index` under
                    // the exclusive write lock while still failing closed on
                    // unsupported schemas, symlinks, over-cap files, or I/O errors.
                    tracing::warn!(
                        store_root = %store_root.display(),
                        error = %err,
                        "rebuilding malformed project virtual-store index"
                    );
                    (None, true)
                }
                Err(other) => return Err(other.into_lpm_error()),
            };
        let had_existing = existing_opt.is_some();
        let mut index = existing_opt.unwrap_or_default();
        let mut pruned_existing = false;
        if let Some(active) = retain_keys
            && index.retain_keys(active)
        {
            pruned_existing = true;
        }
        let has_retained_upserts = upserts
            .keys()
            .any(|k| retain_keys.is_none_or(|active| active.contains(k.as_str())));
        let changed = has_retained_upserts || pruned_existing || healed_malformed;
        if !changed && had_existing {
            return Ok(());
        }
        let has_any_merged_entry = !index.entries.is_empty() || has_retained_upserts;
        if !has_any_merged_entry && !had_existing && !healed_malformed {
            return Ok(());
        }
        let final_path = store_root.join(PROJECT_STORE_INDEX_FILENAME);
        match stream_compact_store_index(
            &final_path,
            &index.entries,
            upserts,
            retain_keys,
            max_bytes,
        )? {
            StreamWriteOutcome::Written => {
                STORE_INDEX_WRITE_GEN.fetch_add(1, Ordering::AcqRel);
                return Ok(());
            }
            StreamWriteOutcome::ExceededCap(written) => {
                tracing::warn!(
                    store_root = %store_root.display(),
                    serialized_bytes = written,
                    max_bytes,
                    "project virtual-store index exceeds size cap; falling back to per-entry sidecars"
                );
            }
        }
        // Merged index exceeds the bounded read cap: fall back to writing
        // per-entry `.lpm-link-meta.json` sidecars for the retained new/updated
        // entries so `LinkMeta::read_from` resolves them without publishing an
        // unreadable `.store-index`.
        for (key_dir, meta) in upserts {
            if let Some(active) = retain_keys
                && !active.contains(key_dir.as_str())
            {
                continue;
            }
            let entry_dir = store_root.join(key_dir);
            let entry_meta = entry_dir.symlink_metadata().map_err(|e| {
                LpmError::Store(format!(
                    "failed to inspect project virtual-store entry {} for sidecar fallback: {e}",
                    entry_dir.display()
                ))
            })?;
            if !entry_meta.is_dir() || is_symlink_or_junction(&entry_meta) {
                return Err(LpmError::Store(format!(
                    "refusing to write fallback sidecar into non-directory or symlink {}",
                    entry_dir.display()
                )));
            }
            meta.borrow().write_to(&entry_dir)?;
        }
        if pruned_existing || healed_malformed {
            let _ = index.write_to_with_max_bytes(store_root, max_bytes);
        }
        Ok(())
    }

    fn store_cached_index(
        store_root: &Path,
        stamp: StoreIndexFileStamp,
        mtime: Option<std::time::SystemTime>,
        index: Option<Arc<ProjectStoreIndex>>,
    ) {
        let mut cache = store_index_read_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = cache
            .iter_mut()
            .find(|entry| entry.store_root == store_root)
        {
            slot.stamp = stamp;
            slot.mtime = mtime;
            slot.index = index;
        } else {
            if cache.len() >= 8 {
                cache.remove(0);
            }
            cache.push(CachedStoreIndex {
                store_root: store_root.to_path_buf(),
                stamp,
                mtime,
                index,
            });
        }
    }

    fn lookup_for_link_dir(link_dir: &Path) -> Option<(LinkMeta, Option<std::time::SystemTime>)> {
        let store_root = link_dir.parent()?;
        let key_dir = link_dir.file_name()?.to_str()?;
        // Reconstruct `store_root.join(key_dir)` before `symlink_metadata()`
        // so a trailing slash on `link_dir` cannot dereference a symlink.
        let normalized_link_dir = store_root.join(key_dir);
        let link_meta = normalized_link_dir.symlink_metadata().ok()?;
        if !link_meta.is_dir() || is_symlink_or_junction(&link_meta) {
            return None;
        }
        let root_meta = store_root.symlink_metadata().ok()?;
        if !root_meta.is_dir() || is_symlink_or_junction(&root_meta) {
            return None;
        }
        let index_path = store_root.join(PROJECT_STORE_INDEX_FILENAME);
        let write_gen = STORE_INDEX_WRITE_GEN.load(Ordering::Acquire);
        let probe_stamp = StoreIndexFileStamp::probe_path(write_gen, &index_path)?;
        {
            let cache = store_index_read_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache
                .iter()
                .find(|entry| entry.store_root == store_root && entry.stamp == probe_stamp)
            {
                return hit
                    .index
                    .as_ref()
                    .and_then(|idx| idx.entries.get(key_dir))
                    .cloned()
                    .map(|meta| (meta, hit.mtime));
            }
        }
        let read_write_gen = STORE_INDEX_WRITE_GEN.load(Ordering::Acquire);
        match Self::read_from_with_stamp(store_root, read_write_gen) {
            Ok(Some((parsed, mtime, actual_stamp))) => {
                let result = parsed
                    .entries
                    .get(key_dir)
                    .cloned()
                    .map(|meta| (meta, mtime));
                Self::store_cached_index(store_root, actual_stamp, mtime, Some(Arc::new(parsed)));
                result
            }
            Ok(None) => None,
            Err(err) => {
                // Only negative-cache deterministic parse/schema/size failures;
                // transient I/O errors (e.g. sharing violations) must retry.
                if err.is_deterministic_for_stamp() {
                    Self::store_cached_index(store_root, probe_stamp, None, None);
                }
                None
            }
        }
    }
}

/// Validate that `name` is safe to use in `link_dir.join("node_modules").join(name)`.
/// Rejects empty, oversize, control-character, traversal, absolute,
/// Windows-prefix, and backslash forms. Accepts unscoped names (a
/// single segment) and one-`/` scoped names (`@scope/pkg`).
///
/// Centralized here because every v2 consumer joins the sidecar's
/// `name` into a path and must trust that single source. Registry-
/// supplied names ARE strict — this rejects only what a tampered
/// sidecar could plausibly inject.
pub fn map_link_meta_read_error(path: &Path, error: lpm_common::BoundedReadError) -> LpmError {
    LpmError::Store(match error {
        lpm_common::BoundedReadError::TooLarge { .. } => format!(
            "virtual-store link sidecar at {}: refusing to read above the {} byte cap",
            path.display(),
            LINK_META_MAX_BYTES
        ),
        _ => format!(
            "failed to read virtual-store link sidecar at {}: {error}",
            path.display()
        ),
    })
}

pub fn validate_name_for_path_join(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("empty name");
    }
    if name.len() > 214 {
        return Err("exceeds 214-char npm limit");
    }
    match name.split_once('/') {
        None => {
            if name.starts_with('@') {
                return Err("scoped name missing /package component");
            }
            validate_path_segment(name)
        }
        Some((scope, pkg)) => {
            if pkg.contains('/') {
                return Err("name has more than one /");
            }
            if !scope.starts_with('@') {
                return Err("two-component name must start with @scope");
            }
            if scope.len() < 2 {
                return Err("empty scope after @");
            }
            validate_path_segment(&scope[1..])?;
            validate_path_segment(pkg)
        }
    }
}

fn validate_path_segment(s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("empty path segment");
    }
    if s == "." || s == ".." {
        return Err("traversal path segment");
    }
    for c in s.chars() {
        if c.is_control() {
            return Err("control character in name");
        }
        if matches!(
            c,
            '\\' | '/' | ':' | '\0' | '*' | '?' | '"' | '<' | '>' | '|'
        ) {
            return Err("forbidden character in name");
        }
    }
    Ok(())
}

pub(crate) fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::graph_key::{GraphKeyInputs, LinkerModeTag};
    use crate::v2::platform::PlatformTuple;

    fn sample_graph_key() -> GraphKey {
        let inputs = GraphKeyInputs::new(
            "express",
            "4.21.0",
            PlatformTuple::new("darwin", "arm64", None),
            LinkerModeTag::Isolated,
        );
        GraphKey::derive(&inputs)
    }

    fn sample_meta() -> LinkMeta {
        let key = sample_graph_key();
        LinkMeta::new(
            &key,
            "sha512-deadbeef",
            "objects/sha512-deadbeef",
            vec![LinkMetaDep {
                local: "debug".into(),
                target_graph_key: "0".repeat(64),
                target_name: "debug".into(),
                target_version: "4.3.4".into(),
            }],
            Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
        )
    }

    #[test]
    fn round_trip_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let meta = sample_meta();
        let written = meta.write_to(dir.path()).unwrap();
        assert!(written.ends_with(LINK_META_FILENAME));
        let read_back = LinkMeta::read_from(dir.path()).unwrap();
        assert_eq!(meta, read_back);
    }

    #[test]
    fn write_is_atomic_no_tmp_lingers() {
        let dir = tempfile::tempdir().unwrap();
        let meta = sample_meta();
        meta.write_to(dir.path()).unwrap();
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        // Only the final sidecar should remain.
        assert_eq!(entries, vec![LINK_META_FILENAME.to_string()]);
    }

    #[test]
    fn unknown_schema_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.schema = 99;
        let final_path = dir.path().join(LINK_META_FILENAME);
        std::fs::write(&final_path, serde_json::to_vec(&meta).unwrap()).unwrap();
        let err = LinkMeta::read_from(dir.path()).unwrap_err();
        assert!(format!("{err}").contains("unsupported schema 99"));
    }

    #[test]
    fn a_linked_directory_sidecar_round_trips_and_an_older_sidecar_reads_as_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.deps.clear();
        let linked = meta.clone().for_linked_directory();
        linked.write_to(dir.path()).unwrap();
        assert!(LinkMeta::read_from(dir.path()).unwrap().linked_directory);

        let older = serde_json::to_vec(&meta).unwrap();
        assert!(!String::from_utf8_lossy(&older).contains("linked_directory"));
        std::fs::write(dir.path().join(LINK_META_FILENAME), older).unwrap();
        assert!(!LinkMeta::read_from(dir.path()).unwrap().linked_directory);
    }

    #[test]
    fn a_linked_directory_sidecar_recording_stored_content_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let with_deps = sample_meta().for_linked_directory();
        let mut with_tree = sample_meta().for_linked_directory();
        with_tree.deps.clear();
        with_tree.tree_digest = Some("a".repeat(64));
        for meta in [with_deps, with_tree] {
            std::fs::write(
                dir.path().join(LINK_META_FILENAME),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
            let err = LinkMeta::read_from(dir.path()).unwrap_err();
            assert!(
                format!("{err}").contains("records stored content for a linked directory"),
                "{err}"
            );
        }
    }

    #[test]
    fn malformed_json_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(LINK_META_FILENAME), b"{not json").unwrap();
        let err = LinkMeta::read_from(dir.path()).unwrap_err();
        assert!(format!("{err}").contains("malformed virtual-store link sidecar"));
    }

    #[test]
    fn missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = LinkMeta::read_from(dir.path()).unwrap_err();
        assert!(format!("{err}").contains("failed to read virtual-store link sidecar"));
    }

    #[test]
    fn touch_advances_last_referenced_at() {
        let mut meta = sample_meta();
        let before = meta.last_referenced_at;
        // Touch is monotonic non-decreasing on UTC; on fast machines
        // the lpm_common::Timestamp::now() resolution is sub-microsecond so the
        // bump should happen on the same call.
        std::thread::sleep(std::time::Duration::from_millis(2));
        meta.touch();
        assert!(meta.last_referenced_at > before);
    }

    #[test]
    fn touch_on_disk_advances_file_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let meta = sample_meta();
        let path = meta.write_to(dir.path()).unwrap();
        let mtime_before = std::fs::metadata(&path).unwrap().modified().unwrap();
        // FAT/CIFS-tolerant sleep so the mtime delta is observable on
        // every supported test runner.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        LinkMeta::touch_on_disk(&path).unwrap();
        let mtime_after = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert!(mtime_after > mtime_before);
    }

    #[test]
    fn effective_last_referenced_at_takes_max_of_json_and_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let meta = sample_meta();
        let path = meta.write_to(dir.path()).unwrap();
        // The JSON field and the mtime are both ~now after `write_to`
        // — the effective value is dominated by whichever is higher.
        let original_json_field = meta.last_referenced_at;
        let effective = meta.effective_last_referenced_at(&path);
        assert!(
            effective >= original_json_field,
            "effective is at least the JSON field"
        );

        // After a touch, mtime advances past the (frozen) JSON field —
        // effective tracks mtime, NOT the JSON field.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        LinkMeta::touch_on_disk(&path).unwrap();
        let after_touch = meta.effective_last_referenced_at(&path);
        assert!(after_touch > original_json_field);
    }

    /// A sidecar over `LINK_META_MAX_BYTES` must be rejected by the
    /// metadata-len gate before `std::fs::read` allocates the buffer.
    /// Prevents a hostile same-user writer from forcing the
    /// prune/doctor/store diagnostic walk to chew through arbitrary
    /// bytes before deciding the entry is malformed.
    #[test]
    fn read_from_rejects_oversized_sidecar_before_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LINK_META_FILENAME);
        // Write a file just past the cap. Doesn't have to be valid
        // JSON — the size gate fires first.
        let payload = vec![b'{'; (LINK_META_MAX_BYTES + 1) as usize];
        std::fs::write(&path, &payload).unwrap();
        let err = LinkMeta::read_from(dir.path()).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("refusing to read above"), "got: {msg}");
        assert!(msg.contains(&format!("{}", LINK_META_MAX_BYTES)));
    }

    /// A sidecar at or under the cap follows the normal parse path.
    /// Ensures the size gate doesn't over-reject typical real
    /// sidecars.
    #[test]
    fn read_from_accepts_legit_size_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let meta = sample_meta();
        meta.write_to(dir.path()).unwrap();
        let bytes = std::fs::metadata(dir.path().join(LINK_META_FILENAME))
            .unwrap()
            .len();
        assert!(
            bytes < LINK_META_MAX_BYTES,
            "real sidecar must be well under the cap: {bytes}"
        );
        LinkMeta::read_from(dir.path()).unwrap();
    }

    /// L55: a tampered sidecar with `name = "../../etc/passwd"` must
    /// be rejected at read time so downstream `link_dir.join(name)`
    /// can't resolve outside the link directory.
    #[test]
    fn read_from_rejects_sidecar_with_path_traversal_in_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.name = "../../etc/passwd".into();
        std::fs::write(
            dir.path().join(LINK_META_FILENAME),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        let err = LinkMeta::read_from(dir.path()).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("unsafe name"), "got: {msg}");
    }

    /// L55: an absolute name like `/etc/passwd` must be rejected.
    #[test]
    fn read_from_rejects_sidecar_with_absolute_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.name = "/etc/passwd".into();
        std::fs::write(
            dir.path().join(LINK_META_FILENAME),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        assert!(LinkMeta::read_from(dir.path()).is_err());
    }

    /// L55: a Windows backslash or drive prefix must be rejected.
    #[test]
    fn read_from_rejects_sidecar_with_backslash_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.name = r"foo\..\bar".into();
        std::fs::write(
            dir.path().join(LINK_META_FILENAME),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        assert!(LinkMeta::read_from(dir.path()).is_err());
    }

    /// L55: a control character in the name must be rejected before
    /// any path join (this is also a terminal-spoofing avenue if it
    /// ever reaches a human emitter).
    #[test]
    fn read_from_rejects_sidecar_with_control_char_in_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = sample_meta();
        meta.name = "foo\x1b[31mbar".into();
        std::fs::write(
            dir.path().join(LINK_META_FILENAME),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        assert!(LinkMeta::read_from(dir.path()).is_err());
    }

    /// L55: legit unscoped names and legit scoped names both parse OK
    /// — the validator widens nothing for tampered shapes while keeping
    /// the registry-supplied shapes intact.
    #[test]
    fn validate_name_accepts_legit_unscoped_and_scoped_shapes() {
        assert!(validate_name_for_path_join("react").is_ok());
        assert!(validate_name_for_path_join("@scope/pkg").is_ok());
        assert!(validate_name_for_path_join("debug").is_ok());
        assert!(validate_name_for_path_join("@lpm.dev/owner.pkg").is_ok());
    }

    /// L55: unit-level coverage for the validator's reject set so
    /// future edits can't regress the contract without a failing test.
    #[test]
    fn validate_name_rejects_dangerous_shapes() {
        assert!(validate_name_for_path_join("").is_err());
        assert!(validate_name_for_path_join("..").is_err());
        assert!(validate_name_for_path_join(".").is_err());
        assert!(validate_name_for_path_join("../escape").is_err());
        assert!(validate_name_for_path_join("/abs").is_err());
        assert!(validate_name_for_path_join("a/b/c").is_err());
        assert!(validate_name_for_path_join("@scope").is_err());
        assert!(validate_name_for_path_join("@/pkg").is_err());
        assert!(validate_name_for_path_join("foo\\bar").is_err());
        assert!(validate_name_for_path_join("foo\0bar").is_err());
        // 215 chars > 214 limit.
        assert!(validate_name_for_path_join(&"a".repeat(215)).is_err());
    }

    #[test]
    fn graph_key_digest_hex_round_trips() {
        let key = sample_graph_key();
        let meta = LinkMeta::new(
            &key,
            "sha512-x",
            "objects/sha512-x",
            vec![],
            Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
        );
        // The recorded digest hex must match the GraphKey's own.
        assert_eq!(meta.graph_key_digest_hex, key.digest_hex());
        // And feeding it back through GraphKey::from_recorded yields
        // the same key.
        let mut digest_bytes = [0u8; 32];
        let raw = hex::decode(&meta.graph_key_digest_hex).unwrap();
        digest_bytes.copy_from_slice(&raw);
        let reconstructed = GraphKey::from_recorded(&meta.name, &meta.version, digest_bytes);
        assert_eq!(reconstructed, key);
    }

    #[test]
    fn read_from_rejects_graph_key_digest_outside_exact_lower_hex_shape() {
        for invalid in ["../../outside".into(), "A".repeat(64), "a".repeat(63)] {
            let dir = tempfile::tempdir().unwrap();
            let mut meta = sample_meta();
            meta.graph_key_digest_hex = invalid;
            std::fs::write(
                dir.path().join(LINK_META_FILENAME),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();

            assert!(LinkMeta::read_from(dir.path()).is_err());
        }
    }

    #[test]
    fn project_store_index_round_trips_merges_prunes_and_backs_link_meta_read_from() {
        let store_root = tempfile::tempdir().unwrap();
        let meta_a = sample_meta();
        let key_a = meta_a.graph_key.clone();
        let entry_a = store_root.path().join(&key_a);
        std::fs::create_dir_all(&entry_a).unwrap();

        let mut upserts = HashMap::new();
        upserts.insert(key_a, meta_a.clone());
        ProjectStoreIndex::merge_and_write(store_root.path(), upserts, None).unwrap();

        // `LinkMeta::read_from` transparently resolves entries stored in `.store-index`.
        let loaded = LinkMeta::read_from(&entry_a).unwrap();
        assert_eq!(loaded.graph_key_digest_hex, meta_a.graph_key_digest_hex);
        assert_eq!(loaded.name, meta_a.name);

        // Per-entry `.lpm-link-meta.json` still takes precedence over `.store-index`.
        let mut override_meta = meta_a;
        override_meta.source_sri = "sha512-local-override".into();
        override_meta.write_to(&entry_a).unwrap();
        let from_file = LinkMeta::read_from(&entry_a).unwrap();
        assert_eq!(from_file.source_sri, "sha512-local-override");
        std::fs::remove_file(entry_a.join(LINK_META_FILENAME)).unwrap();

        // Pruning via `merge_and_write` removes stale keys and invalidates the read cache.
        let active: HashSet<&str> = HashSet::new();
        ProjectStoreIndex::merge_and_write(store_root.path(), HashMap::new(), Some(&active))
            .unwrap();
        assert!(
            LinkMeta::read_from(&entry_a).is_err(),
            "pruned entry must no longer resolve from .store-index"
        );
    }

    #[test]
    fn project_store_index_merge_self_heals_malformed_json_and_preserves_schema_guard() {
        let store_root = tempfile::tempdir().unwrap();
        let index_path = store_root.path().join(PROJECT_STORE_INDEX_FILENAME);
        std::fs::write(&index_path, b"{truncated-json").unwrap();

        let meta_a = sample_meta();
        let key_a = meta_a.graph_key.clone();
        let entry_a = store_root.path().join(&key_a);
        std::fs::create_dir_all(&entry_a).unwrap();

        let pending = PendingStoreIndex::new();
        pending.insert(key_a.clone(), meta_a.clone());
        pending
            .flush_to(store_root.path())
            .expect("malformed .store-index must self-heal on merge");
        assert!(
            pending.get_cloned(&key_a).is_none(),
            "successfully flushed entries must be removed from PendingStoreIndex"
        );
        let loaded = LinkMeta::read_from(&entry_a).expect("healed index must serve entry");
        assert_eq!(loaded.name, meta_a.name);

        // Unsupported future schema (including breaking entry payloads that do
        // not deserialize as schema-1 `LinkMeta`) must still fail closed and
        // keep pending entries intact.
        std::fs::write(
            &index_path,
            br#"{"schema":999,"entries":{"pkg":{"newFormat":true}}}"#,
        )
        .unwrap();
        pending.insert(key_a.clone(), meta_a.clone());
        assert!(
            pending.flush_to(store_root.path()).is_err(),
            "unsupported future schema with breaking payload must fail closed"
        );
        assert!(
            pending.get_cloned(&key_a).is_some(),
            "failed flush must preserve pending entries in PendingStoreIndex"
        );

        // Missing root with pending upserts must fail (preserving pending entries)
        // rather than silently discarding writes.
        let missing_root = store_root.path().join("does-not-exist");
        assert!(
            pending.flush_to(&missing_root).is_err(),
            "missing store root with pending upserts must return an error"
        );
        assert!(
            pending.get_cloned(&key_a).is_some(),
            "missing store root error must preserve pending entries"
        );

        // Oversized index cap falls back cleanly to per-entry `.lpm-link-meta.json`
        // sidecars without publishing an unreadable `.store-index`.
        let capped_root = tempfile::tempdir().unwrap();
        let capped_entry = capped_root.path().join(&key_a);
        std::fs::create_dir_all(&capped_entry).unwrap();
        let mut upserts = HashMap::new();
        upserts.insert(key_a, meta_a.clone());
        ProjectStoreIndex::merge_and_write_with_max_bytes(capped_root.path(), upserts, None, 32)
            .expect("over-cap merge should fall back to per-entry sidecars");
        assert!(
            !capped_root
                .path()
                .join(PROJECT_STORE_INDEX_FILENAME)
                .exists(),
            "over-cap merge must not write an unreadable .store-index"
        );
        assert!(
            capped_entry.join(LINK_META_FILENAME).is_file(),
            "over-cap merge must write per-entry .lpm-link-meta.json fallback"
        );
        let fallback_loaded = LinkMeta::read_from(&capped_entry).unwrap();
        assert_eq!(fallback_loaded.name, meta_a.name);
    }

    #[test]
    fn project_store_index_reads_legacy_schema_1_and_writes_compact_schema_2() {
        let store_root = tempfile::tempdir().unwrap();
        let meta_a = sample_meta();
        let key_a = meta_a.graph_key.clone();
        let entry_a = store_root.path().join(&key_a);
        std::fs::create_dir_all(&entry_a).unwrap();

        // Write a legacy schema-1 `.store-index` payload directly.
        let mut legacy_entries = HashMap::new();
        legacy_entries.insert(key_a.clone(), meta_a.clone());
        let legacy = LegacyStoreIndex {
            schema: PROJECT_STORE_INDEX_LEGACY_SCHEMA_VERSION,
            entries: legacy_entries,
        };
        let legacy_json = serde_json::to_vec(&legacy).unwrap();
        let index_path = store_root.path().join(PROJECT_STORE_INDEX_FILENAME);
        std::fs::write(&index_path, &legacy_json).unwrap();

        let loaded_v1 = LinkMeta::read_from(&entry_a).expect("legacy schema-1 index must load");
        assert_eq!(loaded_v1, meta_a);

        // Rewriting upgrades to compact schema-2 and shrinks the file while
        // preserving exact lossless `LinkMeta` round-trip fidelity.
        let mut upserts = HashMap::new();
        upserts.insert(key_a, meta_a.clone());
        ProjectStoreIndex::merge_and_write(store_root.path(), upserts, None).unwrap();
        let compact_bytes = std::fs::read(&index_path).unwrap();
        assert!(
            compact_bytes.len() < legacy_json.len(),
            "compact schema-2 ({}) must be smaller than legacy schema-1 ({})",
            compact_bytes.len(),
            legacy_json.len()
        );
        let loaded_v2 = LinkMeta::read_from(&entry_a).expect("compact schema-2 index must load");
        assert_eq!(loaded_v2, meta_a);

        // Schema-2 index missing top-level `platform` with an entry omitting `p`
        // MUST fail closed as malformed (not silently drop all entries).
        let mut parsed_json: serde_json::Value = serde_json::from_slice(&compact_bytes).unwrap();
        parsed_json.as_object_mut().unwrap().remove("platform");
        std::fs::write(&index_path, serde_json::to_vec(&parsed_json).unwrap()).unwrap();
        assert!(
            ProjectStoreIndex::read_from(store_root.path()).is_err(),
            "schema-2 index missing hoisted platform must fail closed"
        );

        // Schema-2 entry with empty object_path (`o` and `op` omitted while `ld`
        // is false) or invalid graph digest MUST fail closed as malformed rather
        // than being silently dropped.
        let mut missing_obj: serde_json::Value = serde_json::from_slice(&compact_bytes).unwrap();
        missing_obj["entries"][&meta_a.graph_key]
            .as_object_mut()
            .unwrap()
            .remove("o");
        std::fs::write(&index_path, serde_json::to_vec(&missing_obj).unwrap()).unwrap();
        assert!(
            ProjectStoreIndex::read_from(store_root.path()).is_err(),
            "schema-2 entry missing both o and op while ld=false must fail closed"
        );

        let mut bad_digest: serde_json::Value = serde_json::from_slice(&compact_bytes).unwrap();
        bad_digest["entries"][&meta_a.graph_key]["g"] = serde_json::Value::String("not-hex".into());
        std::fs::write(&index_path, serde_json::to_vec(&bad_digest).unwrap()).unwrap();
        assert!(
            ProjectStoreIndex::read_from(store_root.path()).is_err(),
            "schema-2 entry with invalid graph digest must fail closed"
        );

        // `read_sidecar_if_present` returns Ok(None) when absent, Ok(Some) when valid,
        // and Err when corrupt.
        assert!(
            LinkMeta::read_sidecar_if_present(&entry_a)
                .unwrap()
                .is_none()
        );
        meta_a.write_to(&entry_a).unwrap();
        assert_eq!(
            LinkMeta::read_sidecar_if_present(&entry_a)
                .unwrap()
                .as_ref(),
            Some(&meta_a)
        );
        std::fs::write(entry_a.join(LINK_META_FILENAME), b"{corrupt").unwrap();
        assert!(
            LinkMeta::read_sidecar_if_present(&entry_a).is_err(),
            "corrupt per-entry sidecar must fail closed"
        );
    }

    #[test]
    fn project_store_index_v3_elides_default_object_path_and_preserves_non_default_and_v2() {
        let store_root = tempfile::tempdir().unwrap();
        let sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let expected_seg = crate::v2::store::sri_to_segment(sri).expect("valid sha512 SRI");
        let default_obj_path = format!("objects/{expected_seg}");
        let mut meta_default = sample_meta();
        meta_default.source_sri = sri.to_string();
        meta_default.object_path = default_obj_path;

        let mut meta_custom = sample_meta();
        meta_custom.name = "pkg-custom".to_string();
        meta_custom.graph_key = format!(
            "pkg-custom@{} +{}",
            meta_custom.version,
            &meta_custom.graph_key_digest_hex[..GraphKey::SHORT_HEX_LEN]
        )
        .replace(' ', "");
        meta_custom.source_sri = sri.to_string();
        meta_custom.object_path = "objects/custom-non-default-segment".to_string();

        let mut upserts = HashMap::new();
        upserts.insert(meta_default.graph_key.clone(), meta_default.clone());
        upserts.insert(meta_custom.graph_key.clone(), meta_custom.clone());
        ProjectStoreIndex::merge_and_write(store_root.path(), upserts, None).unwrap();

        let index_path = store_root.path().join(PROJECT_STORE_INDEX_FILENAME);
        let raw = std::fs::read(&index_path).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(json["schema"], PROJECT_STORE_INDEX_SCHEMA_VERSION);
        assert!(
            json["entries"][&meta_default.graph_key].get("o").is_none(),
            "schema-3 must elide redundant default objects/<seg> path"
        );
        assert_eq!(
            json["entries"][&meta_custom.graph_key]["o"].as_str(),
            Some("custom-non-default-segment"),
            "schema-3 must retain non-default object_path segment"
        );

        let loaded = ProjectStoreIndex::read_from(store_root.path())
            .unwrap()
            .expect("schema-3 index must decode");
        assert_eq!(loaded.get(&meta_default.graph_key), Some(&meta_default));
        assert_eq!(loaded.get(&meta_custom.graph_key), Some(&meta_custom));

        // Schema-2 files missing `o` must still fail closed.
        let mut v2_missing_o = json;
        v2_missing_o["schema"] = serde_json::json!(PROJECT_STORE_INDEX_V2_SCHEMA_VERSION);
        std::fs::write(&index_path, serde_json::to_vec(&v2_missing_o).unwrap()).unwrap();
        assert!(
            ProjectStoreIndex::read_from(store_root.path()).is_err(),
            "schema-2 index with omitted o must still fail closed"
        );
    }
}
