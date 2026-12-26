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

use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_common::Timestamp;
use serde::{Deserialize, Serialize};

use crate::v2::graph_key::GraphKey;

/// Sidecar file name. Lives at the root of every
/// `links/<graph-key>/` directory (not inside `node_modules/`).
pub const LINK_META_FILENAME: &str = ".lpm-link-meta.json";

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
        let bytes = lpm_common::read_text_file_capped_nofollow(&path, LINK_META_MAX_BYTES)
            .map_err(|error| map_link_meta_read_error(&path, error))?;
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

    /// Read a sidecar and return the file's mtime from the same descriptor.
    pub(crate) fn read_from_with_mtime(
        link_dir: &Path,
    ) -> Result<(Self, Option<std::time::SystemTime>), LpmError> {
        let path = link_dir.join(LINK_META_FILENAME);
        let (bytes, metadata) =
            lpm_common::read_text_file_capped_nofollow_with_metadata(&path, LINK_META_MAX_BYTES)
                .map_err(|error| map_link_meta_read_error(&path, error))?;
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
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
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
            .tree_digest
            .as_deref()
            .is_some_and(|digest| !is_lower_hex_digest(digest))
        {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} has invalid CAS tree digest",
                path.display()
            )));
        }
        if parsed.linked_directory && (!parsed.deps.is_empty() || parsed.tree_digest.is_some()) {
            return Err(LpmError::Store(format!(
                "virtual-store link sidecar at {} records stored content for a linked directory",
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
}
