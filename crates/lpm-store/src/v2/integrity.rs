use std::path::{Path, PathBuf};

use lpm_common::{LpmError, write_file_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::fs_util::tmp_sibling;
use super::object_record::{
    ObjectRecord, has_object_record, read_object_record, read_object_record_with_parent_check,
    remove_object_record_best_effort, replace_object_record, settle_object_record_after_publish,
    write_object_record_before_publish,
};
use super::tree_hash::{
    ClonePreservedDigests, TreeContentSchema, TreeIntegrities, compute_object_tree_integrities,
    compute_object_tree_integrities_for_schema, compute_tree_metadata_integrity,
};

/// Store-owned metadata namespace for object attributes that must not
/// collide with package contents.
pub(crate) const OBJECT_METADATA_DIR: &str = ".lpm-object-meta";
const LOCAL_SOURCE_OBJECT_SENTINEL: &str = "local-source";

/// Object identity sidecar. `.integrity` records the source tarball SRI;
/// this file records the policy-specific digest used for object and link
/// reuse.
pub(crate) const OBJECT_INTEGRITY_FILENAME: &str = ".lpm-object-integrity";
pub(crate) const TREE_SNAPSHOT_FILENAME: &str = ".lpm-tree-snapshot.json";
const TREE_SNAPSHOT_MAX_BYTES: u64 = 4096;
const OBJECT_SOURCE_SRI_MAX_BYTES: u64 = 1024;
pub use lpm_common::{ENV_V2_OBJECT_INTEGRITY, ObjectIntegrityPolicy};
/// Explicit opt-in for ephemeral CI runners restoring `~/.lpm/store` from an
/// archive (which bumps file `ctime`, truncates `mtime` subseconds, and alters
/// directory `st_size` while preserving regular-file size, mode, and whole-second
/// `mtime`). Honored only under `ObjectIntegrityPolicy::Source` (never `Tree`)
/// and never overwrites strict `metadata_integrity` or shallow guards.
pub const ENV_TRUST_RESTORED_STORE: &str = "LPM_TRUST_RESTORED_STORE";

static TRUST_RESTORED_STORE_CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static TRUST_RESTORED_STORE_WARNED: std::sync::Once = std::sync::Once::new();

#[cfg(any(test, debug_assertions))]
static TRUST_RESTORED_STORE_TEST_OVERRIDE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

#[cfg(any(test, debug_assertions))]
static TRUST_RESTORED_STORE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(any(test, debug_assertions))]
pub struct TrustRestoredStoreOverrideGuard {
    previous: u8,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(any(test, debug_assertions))]
impl Drop for TrustRestoredStoreOverrideGuard {
    fn drop(&mut self) {
        TRUST_RESTORED_STORE_TEST_OVERRIDE
            .store(self.previous, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(any(test, debug_assertions))]
pub fn override_trust_restored_store_for_test(
    value: Option<bool>,
) -> TrustRestoredStoreOverrideGuard {
    let lock = TRUST_RESTORED_STORE_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let encoded = match value {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    let previous =
        TRUST_RESTORED_STORE_TEST_OVERRIDE.swap(encoded, std::sync::atomic::Ordering::SeqCst);
    TrustRestoredStoreOverrideGuard {
        previous,
        _lock: lock,
    }
}

fn parse_trust_restored_store_env() -> bool {
    std::env::var(ENV_TRUST_RESTORED_STORE)
        .ok()
        .is_some_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

pub fn trust_restored_store_from_env() -> bool {
    #[cfg(any(test, debug_assertions))]
    {
        match TRUST_RESTORED_STORE_TEST_OVERRIDE.load(std::sync::atomic::Ordering::SeqCst) {
            1 => return false,
            2 => return true,
            _ => {}
        }
    }
    *TRUST_RESTORED_STORE_CACHED.get_or_init(parse_trust_restored_store_env)
}

/// Whether restored-store ctime/subsecond-mtime tolerance is active for `policy`.
///
/// Strict `ObjectIntegrityPolicy::Tree` never weakens tamper detection, even
/// when `LPM_TRUST_RESTORED_STORE` is set in the environment.
pub fn trust_restored_store_enabled(policy: ObjectIntegrityPolicy) -> bool {
    if policy != ObjectIntegrityPolicy::Source {
        return false;
    }
    let enabled = trust_restored_store_from_env();
    if enabled {
        TRUST_RESTORED_STORE_WARNED.call_once(|| {
            tracing::warn!(
                "{ENV_TRUST_RESTORED_STORE} is enabled: reusing restored source-policy store entries via ctime-free metadata digests without content rehashing"
            );
        });
    }
    enabled
}

pub(crate) fn object_integrity_policy_from_env() -> ObjectIntegrityPolicy {
    ObjectIntegrityPolicy::from_env_value(std::env::var(ENV_V2_OBJECT_INTEGRITY).ok().as_deref())
}

// Git-style racily-clean safety window: if package mtimes were within 2 seconds
// of snapshot capture, fall back to full metadata hashing to catch same-tick edits.
pub(crate) const SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS: i128 = 2_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShallowPackageGuard {
    pub(crate) package_dir_mtime_nanos: i128,
    pub(crate) package_dir_ctime_nanos: Option<i128>,
    pub(crate) package_json_size: u64,
    pub(crate) package_json_mtime_nanos: i128,
    pub(crate) package_json_ctime_nanos: Option<i128>,
    pub(crate) package_dir_entry_count: Option<u64>,
    pub(crate) captured_at_nanos: Option<i128>,
}

impl ShallowPackageGuard {
    /// Returns true iff `self` was captured safely after both directory and
    /// manifest mtimes (outside the racily-clean window).
    pub(crate) fn is_non_racy(&self) -> bool {
        let Some(captured_at) = self.captured_at_nanos else {
            return false;
        };
        captured_at.saturating_sub(self.package_dir_mtime_nanos)
            >= SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS
            && captured_at.saturating_sub(self.package_json_mtime_nanos)
                >= SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS
    }

    /// Returns true iff `self` (the current filesystem observation) matches
    /// `recorded`, `recorded` was captured safely after both mtimes (outside
    /// the racily-clean window), and `recorded` was not captured in the future
    /// relative to `self`.
    pub(crate) fn matches_non_racy(&self, recorded: &ShallowPackageGuard) -> bool {
        let not_future = match (recorded.captured_at_nanos, self.captured_at_nanos) {
            (Some(captured_at), Some(observed_at)) => captured_at <= observed_at,
            _ => false,
        };
        self.observes_the_same_package_root(recorded) && recorded.is_non_racy() && not_future
    }

    /// Returns true iff `self` (the current filesystem observation) matches
    /// `recorded`, read right after a clone that started at
    /// `cloned_after_nanos`, and both of `recorded`'s change times come from
    /// that clone: no earlier than its start and strictly before the
    /// capture. On APFS every later change to the package root moves a change
    /// time, which no caller can set, past the capture, so the clone needs no
    /// racily clean wait.
    pub(crate) fn matches_clone_capture(
        &self,
        recorded: &ShallowPackageGuard,
        cloned_after_nanos: Option<i128>,
    ) -> bool {
        let (
            Some(cloned_after),
            Some(captured_at),
            Some(observed_at),
            Some(dir_ctime),
            Some(json_ctime),
        ) = (
            cloned_after_nanos,
            recorded.captured_at_nanos,
            self.captured_at_nanos,
            recorded.package_dir_ctime_nanos,
            recorded.package_json_ctime_nanos,
        )
        else {
            return false;
        };
        let made_by_the_clone =
            |change_time: i128| cloned_after <= change_time && change_time < captured_at;
        self.observes_the_same_package_root(recorded)
            && made_by_the_clone(dir_ctime)
            && made_by_the_clone(json_ctime)
            // A clock set back since the capture would let later edits look older.
            && captured_at <= observed_at
    }

    fn observes_the_same_package_root(&self, other: &ShallowPackageGuard) -> bool {
        self.package_dir_mtime_nanos == other.package_dir_mtime_nanos
            && self.package_dir_ctime_nanos == other.package_dir_ctime_nanos
            && self.package_json_size == other.package_json_size
            && self.package_json_mtime_nanos == other.package_json_mtime_nanos
            && self.package_json_ctime_nanos == other.package_json_ctime_nanos
            && self.package_dir_entry_count == other.package_dir_entry_count
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TreeSnapshotWire", into = "TreeSnapshotWire")]
pub(crate) struct TreeSnapshot {
    pub(crate) schema: u32,
    pub(crate) content_integrity: String,
    pub(crate) layout_content_integrity: Option<String>,
    pub(crate) metadata_integrity: String,
    pub(crate) metadata_integrity_no_ctime: Option<String>,
    pub(crate) package_dir_mtime_nanos: Option<i128>,
    pub(crate) package_dir_ctime_nanos: Option<i128>,
    pub(crate) package_json_size: Option<u64>,
    pub(crate) package_json_mtime_nanos: Option<i128>,
    pub(crate) package_json_ctime_nanos: Option<i128>,
    pub(crate) package_dir_entry_count: Option<u64>,
    pub(crate) snapshot_captured_at_nanos: Option<i128>,
    /// For an object: the digests every clone of its tree keeps.
    pub(crate) clone_preserved: Option<ClonePreservedDigests>,
    /// For a link with [`MetadataBasis::ClonePreserved`]: when its clone
    /// started.
    pub(crate) cloned_after_nanos: Option<i128>,
    /// For an object with [`MetadataBasis::StructuralWindow`]: the lower bound
    /// (Unix nanos) of the extraction time window `[extracted_after_nanos,
    /// snapshot_captured_at_nanos]`.
    pub(crate) extracted_after_nanos: Option<i128>,
    pub(crate) metadata_basis: MetadataBasis,
}

/// Wire representation of [`TreeSnapshot`] that keeps `metadata_basis`
/// restricted to values older v2 store readers (`strict` / `clone_preserved`)
/// deserialize cleanly, encoding [`MetadataBasis::StructuralWindow`] via the
/// additive `structural_window` boolean while still accepting the legacy
/// `"metadata_basis": "structural_window"` variant on read.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TreeSnapshotWire {
    schema: u32,
    content_integrity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layout_content_integrity: Option<String>,
    metadata_integrity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata_integrity_no_ctime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_dir_mtime_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_dir_ctime_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_json_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_json_mtime_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_json_ctime_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_dir_entry_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot_captured_at_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clone_preserved: Option<ClonePreservedDigests>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cloned_after_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extracted_after_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "MetadataBasisWire::is_strict")]
    metadata_basis: MetadataBasisWire,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    structural_window: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MetadataBasisWire {
    #[default]
    Strict,
    ClonePreserved,
    StructuralWindow,
}

impl MetadataBasisWire {
    fn is_strict(&self) -> bool {
        *self == Self::Strict
    }
}

impl From<TreeSnapshot> for TreeSnapshotWire {
    fn from(snapshot: TreeSnapshot) -> Self {
        let (metadata_basis, structural_window) = match snapshot.metadata_basis {
            MetadataBasis::Strict => (MetadataBasisWire::Strict, false),
            MetadataBasis::ClonePreserved => (MetadataBasisWire::ClonePreserved, false),
            MetadataBasis::StructuralWindow => (MetadataBasisWire::Strict, true),
        };
        Self {
            schema: snapshot.schema,
            content_integrity: snapshot.content_integrity,
            layout_content_integrity: snapshot.layout_content_integrity,
            metadata_integrity: snapshot.metadata_integrity,
            metadata_integrity_no_ctime: snapshot.metadata_integrity_no_ctime,
            package_dir_mtime_nanos: snapshot.package_dir_mtime_nanos,
            package_dir_ctime_nanos: snapshot.package_dir_ctime_nanos,
            package_json_size: snapshot.package_json_size,
            package_json_mtime_nanos: snapshot.package_json_mtime_nanos,
            package_json_ctime_nanos: snapshot.package_json_ctime_nanos,
            package_dir_entry_count: snapshot.package_dir_entry_count,
            snapshot_captured_at_nanos: snapshot.snapshot_captured_at_nanos,
            clone_preserved: snapshot.clone_preserved,
            cloned_after_nanos: snapshot.cloned_after_nanos,
            extracted_after_nanos: snapshot.extracted_after_nanos,
            metadata_basis,
            structural_window,
        }
    }
}

impl TryFrom<TreeSnapshotWire> for TreeSnapshot {
    type Error = &'static str;

    fn try_from(wire: TreeSnapshotWire) -> Result<Self, Self::Error> {
        let metadata_basis = match (wire.metadata_basis, wire.structural_window) {
            (MetadataBasisWire::ClonePreserved, true) => {
                return Err("conflicting tree snapshot metadata_basis and structural_window");
            }
            (MetadataBasisWire::StructuralWindow, _) | (MetadataBasisWire::Strict, true) => {
                MetadataBasis::StructuralWindow
            }
            (MetadataBasisWire::ClonePreserved, false) => MetadataBasis::ClonePreserved,
            (MetadataBasisWire::Strict, false) => MetadataBasis::Strict,
        };
        Ok(Self {
            schema: wire.schema,
            content_integrity: wire.content_integrity,
            layout_content_integrity: wire.layout_content_integrity,
            metadata_integrity: wire.metadata_integrity,
            metadata_integrity_no_ctime: wire.metadata_integrity_no_ctime,
            package_dir_mtime_nanos: wire.package_dir_mtime_nanos,
            package_dir_ctime_nanos: wire.package_dir_ctime_nanos,
            package_json_size: wire.package_json_size,
            package_json_mtime_nanos: wire.package_json_mtime_nanos,
            package_json_ctime_nanos: wire.package_json_ctime_nanos,
            package_dir_entry_count: wire.package_dir_entry_count,
            snapshot_captured_at_nanos: wire.snapshot_captured_at_nanos,
            clone_preserved: wire.clone_preserved,
            cloned_after_nanos: wire.cloned_after_nanos,
            extracted_after_nanos: wire.extracted_after_nanos,
            metadata_basis,
        })
    }
}

/// What a snapshot's `metadata_integrity` and `metadata_integrity_no_ctime`
/// digest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MetadataBasis {
    /// The tree's own entries, change times included in the first.
    #[default]
    Strict,
    /// For a link cloned from an object without walking the clone: the
    /// object's [`ClonePreservedDigests`], `clone` then `restored`. The
    /// clone gave every entry a change time between `cloned_after_nanos`
    /// and `snapshot_captured_at_nanos`, so the clone is unchanged while its
    /// entries, its package directory included, still match the digests and
    /// keep change times inside that window. Like a strict snapshot's guard,
    /// the shallow guard read right after the clone stands for the whole
    /// tree while the package root still matches it.
    ClonePreserved,
    /// For an object extracted into verified owner-only private staging under
    /// [`ObjectIntegrityPolicy::Source`]: `metadata_integrity` holds the
    /// in-memory structural digest (paths, types, sizes, readonly/exec flags)
    /// derived directly from the verified tar stream, and every entry's on-disk
    /// timestamps must stay within `[extracted_after_nanos,
    /// snapshot_captured_at_nanos]` (with `readonly_files` / restored-store
    /// semantics applied identically to `Strict` during `--deep` / `--force`).
    StructuralWindow,
}

impl TreeSnapshot {
    /// The snapshot an object keeps of its own tree: digests only, no
    /// shallow guard and no layout override, both of which only links use.
    pub(crate) fn for_object_tree(
        content_schema: TreeContentSchema,
        content_integrity: &str,
        metadata_integrity: &str,
        metadata_integrity_no_ctime: &str,
    ) -> Self {
        Self {
            schema: content_schema.snapshot_schema(),
            content_integrity: content_integrity.to_owned(),
            layout_content_integrity: None,
            metadata_integrity: metadata_integrity.to_owned(),
            metadata_integrity_no_ctime: Some(metadata_integrity_no_ctime.to_owned()),
            package_dir_mtime_nanos: None,
            package_dir_ctime_nanos: None,
            package_json_size: None,
            package_json_mtime_nanos: None,
            package_json_ctime_nanos: None,
            package_dir_entry_count: None,
            snapshot_captured_at_nanos: None,
            clone_preserved: None,
            cloned_after_nanos: None,
            extracted_after_nanos: None,
            metadata_basis: MetadataBasis::Strict,
        }
    }

    /// The snapshot an object records under [`ObjectIntegrityPolicy::Source`]
    /// when private-staging extraction skipped per-file `fstat` and per-dir
    /// `OutputTree::validate` walks.
    pub(crate) fn for_structural_window(
        source_content_integrity: &str,
        structural_digest: &str,
        extracted_after_nanos: i128,
        captured_at_nanos: i128,
    ) -> Self {
        Self {
            schema: TreeContentSchema::SequentialV1.snapshot_schema(),
            content_integrity: source_content_integrity.to_owned(),
            layout_content_integrity: None,
            metadata_integrity: structural_digest.to_owned(),
            metadata_integrity_no_ctime: None,
            package_dir_mtime_nanos: None,
            package_dir_ctime_nanos: None,
            package_json_size: None,
            package_json_mtime_nanos: None,
            package_json_ctime_nanos: None,
            package_dir_entry_count: None,
            snapshot_captured_at_nanos: Some(captured_at_nanos),
            clone_preserved: None,
            cloned_after_nanos: None,
            extracted_after_nanos: Some(extracted_after_nanos),
            metadata_basis: MetadataBasis::StructuralWindow,
        }
    }

    pub(crate) fn with_clone_preserved(mut self, digests: Option<ClonePreservedDigests>) -> Self {
        self.clone_preserved = digests;
        self
    }

    pub(crate) fn of_object_tree(integrities: &TreeIntegrities) -> Self {
        Self::for_object_tree(
            integrities.content_schema,
            &integrities.content,
            &integrities.metadata,
            &integrities.metadata_no_ctime,
        )
    }

    pub(crate) fn reset_to_strict_metadata(&mut self, metadata: String, metadata_no_ctime: String) {
        self.metadata_integrity = metadata;
        self.metadata_integrity_no_ctime = Some(metadata_no_ctime);
        self.metadata_basis = MetadataBasis::Strict;
        self.extracted_after_nanos = None;
        self.snapshot_captured_at_nanos = None;
        self.clone_preserved = None;
        self.cloned_after_nanos = None;
    }

    /// Whether every value is one a store writer produces.
    pub(crate) fn is_valid(&self) -> bool {
        TreeContentSchema::from_snapshot_schema(self.schema).is_some()
            && valid_sha256_integrity(&self.content_integrity)
            && self
                .layout_content_integrity
                .as_deref()
                .is_none_or(valid_sha256_integrity)
            && valid_sha256_integrity(&self.metadata_integrity)
            && self
                .metadata_integrity_no_ctime
                .as_deref()
                .is_none_or(valid_sha256_integrity)
            && self
                .clone_preserved
                .as_ref()
                .is_none_or(ClonePreservedDigests::is_valid)
            && match self.metadata_basis {
                MetadataBasis::Strict => self.extracted_after_nanos.is_none(),
                MetadataBasis::ClonePreserved => {
                    self.extracted_after_nanos.is_none()
                        && self.metadata_integrity_no_ctime.is_some()
                        && matches!(
                            (self.cloned_after_nanos, self.snapshot_captured_at_nanos),
                            (Some(cloned_after), Some(cloned_at)) if cloned_after < cloned_at
                        )
                }
                MetadataBasis::StructuralWindow => {
                    self.schema == TreeContentSchema::SequentialV1.snapshot_schema()
                        && self.layout_content_integrity.is_none()
                        && self.metadata_integrity_no_ctime.is_none()
                        && self.package_dir_mtime_nanos.is_none()
                        && self.package_dir_ctime_nanos.is_none()
                        && self.package_json_size.is_none()
                        && self.package_json_mtime_nanos.is_none()
                        && self.package_json_ctime_nanos.is_none()
                        && self.package_dir_entry_count.is_none()
                        && self.clone_preserved.is_none()
                        && self.cloned_after_nanos.is_none()
                        && matches!(
                            (self.extracted_after_nanos, self.snapshot_captured_at_nanos),
                            (Some(start), Some(end)) if start <= end
                        )
                }
            }
    }

    pub(crate) fn content_schema(&self) -> TreeContentSchema {
        TreeContentSchema::from_snapshot_schema(self.schema)
            .unwrap_or(TreeContentSchema::SequentialV1)
    }

    pub(crate) fn shallow_guard(&self) -> Option<ShallowPackageGuard> {
        Some(ShallowPackageGuard {
            package_dir_mtime_nanos: self.package_dir_mtime_nanos?,
            package_dir_ctime_nanos: self.package_dir_ctime_nanos,
            package_json_size: self.package_json_size?,
            package_json_mtime_nanos: self.package_json_mtime_nanos?,
            package_json_ctime_nanos: self.package_json_ctime_nanos,
            package_dir_entry_count: self.package_dir_entry_count,
            captured_at_nanos: self.snapshot_captured_at_nanos,
        })
    }
}

pub(crate) fn now_nanos() -> i128 {
    system_time_nanos(std::time::SystemTime::now())
}

fn system_time_nanos(time: std::time::SystemTime) -> i128 {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn metadata_ctime_nanos(metadata: &std::fs::Metadata) -> Option<i128> {
    use std::os::unix::fs::MetadataExt;
    Some(i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec()))
}

#[cfg(not(unix))]
fn metadata_ctime_nanos(_metadata: &std::fs::Metadata) -> Option<i128> {
    None
}

pub(crate) fn read_shallow_package_guard(package_dir: &Path) -> Option<ShallowPackageGuard> {
    read_shallow_package_guard_with_pkg_json_meta(package_dir, None)
}

pub(crate) fn read_shallow_package_guard_with_pkg_json_meta(
    package_dir: &Path,
    prechecked_pkg_json_meta: Option<&std::fs::Metadata>,
) -> Option<ShallowPackageGuard> {
    let dir_meta = std::fs::symlink_metadata(package_dir).ok()?;
    if !dir_meta.is_dir() || lpm_common::is_symlink_or_junction(&dir_meta) {
        return None;
    }
    let dir_mtime = dir_meta.modified().ok()?;
    let owned_pkg_json_meta;
    let pkg_json_meta = match prechecked_pkg_json_meta {
        Some(meta) => meta,
        None => {
            owned_pkg_json_meta =
                std::fs::symlink_metadata(package_dir.join("package.json")).ok()?;
            &owned_pkg_json_meta
        }
    };
    if !pkg_json_meta.is_file() || lpm_common::is_symlink_or_junction(pkg_json_meta) {
        return None;
    }
    let pkg_json_mtime = pkg_json_meta.modified().ok()?;
    // NTFS directory mtimes quantize to coarse timer ticks, so a same-tick
    // add/remove in `package_dir` can keep `dir_mtime` unchanged; count
    // top-level entries on Windows to detect structural mutations reliably.
    #[cfg(windows)]
    let package_dir_entry_count = {
        let mut count = 0u64;
        for entry in std::fs::read_dir(package_dir).ok()? {
            entry.ok()?;
            count = count.checked_add(1)?;
        }
        Some(count)
    };
    #[cfg(not(windows))]
    let package_dir_entry_count = None;
    Some(ShallowPackageGuard {
        package_dir_mtime_nanos: system_time_nanos(dir_mtime),
        package_dir_ctime_nanos: metadata_ctime_nanos(&dir_meta),
        package_json_size: pkg_json_meta.len(),
        package_json_mtime_nanos: system_time_nanos(pkg_json_mtime),
        package_json_ctime_nanos: metadata_ctime_nanos(pkg_json_meta),
        package_dir_entry_count,
        captured_at_nanos: Some(system_time_nanos(std::time::SystemTime::now())),
    })
}

/// Object digest validated according to the active integrity policy.
#[derive(Debug, Clone)]
pub struct VerifiedObjectIntegrity {
    digest: String,
    source_integrity: Option<bool>,
    source_known_readonly: bool,
    object_dir_owner_writable: bool,
    has_bundled_node_modules: Option<bool>,
    package_json_readonly: Option<bool>,
    optional_peer_names: Option<std::sync::Arc<[String]>>,
    has_bin: Option<bool>,
}

impl PartialEq for VerifiedObjectIntegrity {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest && self.source_integrity == other.source_integrity
    }
}

impl Eq for VerifiedObjectIntegrity {}

impl VerifiedObjectIntegrity {
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.digest
    }

    #[inline]
    pub fn source_known_readonly(&self) -> bool {
        self.source_known_readonly
    }

    #[inline]
    pub fn object_dir_owner_writable(&self) -> bool {
        self.object_dir_owner_writable
    }

    #[inline]
    pub fn has_bundled_node_modules(&self) -> Option<bool> {
        self.has_bundled_node_modules
    }

    #[inline]
    pub fn package_json_readonly(&self) -> Option<bool> {
        self.package_json_readonly
    }

    #[inline]
    pub fn optional_peer_names(&self) -> Option<&[String]> {
        self.optional_peer_names.as_deref()
    }

    #[inline]
    pub fn has_bin(&self) -> Option<bool> {
        self.has_bin
    }

    #[inline]
    pub(crate) fn with_warm_hints(
        mut self,
        source_known_readonly: bool,
        object_dir_owner_writable: bool,
        has_bundled_node_modules: Option<bool>,
    ) -> Self {
        self.source_known_readonly = source_known_readonly;
        self.object_dir_owner_writable = object_dir_owner_writable;
        self.has_bundled_node_modules = has_bundled_node_modules;
        self
    }

    #[inline]
    pub(crate) fn with_manifest_hints(
        mut self,
        package_json_readonly: Option<bool>,
        optional_peer_names: Option<std::sync::Arc<[String]>>,
        has_bin: Option<bool>,
    ) -> Self {
        self.package_json_readonly = package_json_readonly;
        self.optional_peer_names = optional_peer_names;
        self.has_bin = has_bin;
        self
    }

    #[inline]
    pub(crate) fn new(digest: String) -> Self {
        Self {
            digest,
            source_integrity: None,
            source_known_readonly: false,
            object_dir_owner_writable: false,
            has_bundled_node_modules: None,
            package_json_readonly: None,
            optional_peer_names: None,
            has_bin: None,
        }
    }

    #[inline]
    pub(crate) fn new_source(digest: String) -> Self {
        Self {
            digest,
            source_integrity: Some(true),
            source_known_readonly: false,
            object_dir_owner_writable: false,
            has_bundled_node_modules: None,
            package_json_readonly: None,
            optional_peer_names: None,
            has_bin: None,
        }
    }

    #[inline]
    pub(crate) fn new_tree(digest: String) -> Self {
        Self {
            digest,
            source_integrity: Some(false),
            source_known_readonly: false,
            object_dir_owner_writable: false,
            has_bundled_node_modules: None,
            package_json_readonly: None,
            optional_peer_names: None,
            has_bin: None,
        }
    }

    #[inline]
    pub(crate) fn uses_source_integrity(&self) -> Option<bool> {
        self.source_integrity
    }
}

/// Object digest produced by the extraction path for immediate link populate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshObjectIntegrity {
    digest: VerifiedObjectIntegrity,
    clone_preserved: Option<ClonePreservedDigests>,
}

impl FreshObjectIntegrity {
    #[inline]
    pub fn as_str(&self) -> &str {
        self.digest.as_str()
    }

    #[inline]
    pub(crate) fn new(digest: VerifiedObjectIntegrity) -> Self {
        Self {
            digest,
            clone_preserved: None,
        }
    }

    #[inline]
    pub(crate) fn with_clone_preserved(mut self, digests: Option<ClonePreservedDigests>) -> Self {
        self.clone_preserved = digests;
        self
    }

    #[inline]
    pub(crate) fn as_verified(&self) -> &VerifiedObjectIntegrity {
        &self.digest
    }

    #[inline]
    pub fn into_verified(self) -> VerifiedObjectIntegrity {
        self.digest
    }

    #[inline]
    pub(crate) fn clone_preserved(&self) -> Option<&ClonePreservedDigests> {
        self.clone_preserved.as_ref()
    }
}

/// Timing and path counters for one reusable-object validation check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReusableObjectCheckTimings {
    /// End-to-end time spent checking this object candidate.
    pub total_ms: u128,
    /// Whether the object directory was absent before validation.
    pub missing_count: u64,
    /// Time spent checking the object directory completeness predicate.
    pub complete_check_ms: u128,
    /// Number of object integrity sidecar reads.
    pub object_sidecar_read_count: u64,
    /// Time spent reading and validating the object integrity sidecar.
    pub object_sidecar_read_ms: u128,
    /// Number of metadata snapshot reads attempted.
    pub snapshot_read_count: u64,
    /// Time spent reading and parsing metadata snapshots.
    pub snapshot_read_ms: u128,
    /// Number of candidates accepted by the metadata-snapshot fast path.
    pub snapshot_hit_count: u64,
    /// Number of candidates that missed the metadata-snapshot fast path.
    pub snapshot_miss_count: u64,
    /// Number of metadata-only tree hash computations.
    pub metadata_hash_count: u64,
    /// Time spent hashing tree metadata.
    pub metadata_hash_ms: u128,
    /// Number of full content-tree hash fallbacks.
    pub full_hash_count: u64,
    /// Time spent hashing full object contents.
    pub full_hash_ms: u128,
    /// Number of object directories removed as unusable.
    pub removed_count: u64,
    /// Time spent removing unusable object directories.
    pub remove_ms: u128,
    /// Number of v3 source-record reads attempted.
    pub cas_source_record_read_count: u64,
    /// Time spent reading and parsing v3 source records.
    pub cas_source_record_read_ms: u128,
    /// Number of v3 tree-manifest reads performed.
    pub cas_manifest_read_count: u64,
    /// Time spent reading v3 tree-manifest bytes.
    pub cas_manifest_read_ms: u128,
    /// Time spent hashing, parsing, and validating v3 tree manifests.
    pub cas_manifest_validate_ms: u128,
    /// Number of v3 blob metadata reads performed.
    pub cas_blob_stat_count: u64,
    /// Number of shared v3 blob stats reused inside one validation batch.
    pub cas_blob_stat_cache_hit_count: u64,
    /// Time spent reading and checking v3 blob metadata.
    pub cas_blob_stat_ms: u128,
    /// Number of v3 source-validation record reads attempted.
    pub cas_source_validation_read_count: u64,
    /// Time spent reading and parsing v3 source-validation records.
    pub cas_source_validation_read_ms: u128,
    /// Number of v3 blob content rehashes after metadata changes.
    pub cas_blob_rehash_count: u64,
    /// Time spent rehashing v3 blobs after metadata changes.
    pub cas_blob_rehash_ms: u128,
}

impl ReusableObjectCheckTimings {
    pub(crate) fn record_file_cas(&mut self, timings: crate::v3::FileCasReuseTimings) {
        self.cas_source_record_read_count = self
            .cas_source_record_read_count
            .saturating_add(timings.source_record_read_count);
        self.cas_source_record_read_ms = self
            .cas_source_record_read_ms
            .saturating_add(timings.source_record_read_ms);
        self.cas_manifest_read_count = self
            .cas_manifest_read_count
            .saturating_add(timings.manifest_read_count);
        self.cas_manifest_read_ms = self
            .cas_manifest_read_ms
            .saturating_add(timings.manifest_read_ms);
        self.cas_manifest_validate_ms = self
            .cas_manifest_validate_ms
            .saturating_add(timings.manifest_validate_ms);
        self.cas_blob_stat_count = self
            .cas_blob_stat_count
            .saturating_add(timings.blob_stat_count);
        self.cas_blob_stat_cache_hit_count = self
            .cas_blob_stat_cache_hit_count
            .saturating_add(timings.blob_stat_cache_hit_count);
        self.cas_blob_stat_ms = self.cas_blob_stat_ms.saturating_add(timings.blob_stat_ms);
        self.cas_source_validation_read_count = self
            .cas_source_validation_read_count
            .saturating_add(timings.source_validation_read_count);
        self.cas_source_validation_read_ms = self
            .cas_source_validation_read_ms
            .saturating_add(timings.source_validation_read_ms);
        self.cas_blob_rehash_count = self
            .cas_blob_rehash_count
            .saturating_add(timings.blob_rehash_count);
        self.cas_blob_rehash_ms = self
            .cas_blob_rehash_ms
            .saturating_add(timings.blob_rehash_ms);
    }
}

pub(crate) fn try_migrate_legacy_tree_object_integrity_to_source(
    dir: &Path,
    source_sri: &str,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    let legacy_integrity = read_object_integrity(dir)?;
    let actual = compute_tree_integrities_matching_expected(dir, &legacy_integrity)?;
    migrate_legacy_tree_object_integrity_to_source(dir, source_sri, &legacy_integrity, &actual)
}

pub(crate) fn try_migrate_legacy_tree_object_integrity_to_source_with_timings(
    dir: &Path,
    source_sri: &str,
    timings: &mut ReusableObjectCheckTimings,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    timings.object_sidecar_read_count = timings.object_sidecar_read_count.saturating_add(1);
    let sidecar_start = std::time::Instant::now();
    let legacy_integrity = read_object_integrity(dir)?;
    timings.object_sidecar_read_ms = timings
        .object_sidecar_read_ms
        .saturating_add(sidecar_start.elapsed().as_millis());

    timings.full_hash_count = timings.full_hash_count.saturating_add(1);
    let full_hash_start = std::time::Instant::now();
    let actual = compute_tree_integrities_matching_expected(dir, &legacy_integrity)?;
    timings.full_hash_ms = timings
        .full_hash_ms
        .saturating_add(full_hash_start.elapsed().as_millis());

    migrate_legacy_tree_object_integrity_to_source(dir, source_sri, &legacy_integrity, &actual)
}

pub(crate) fn verified_source_object_integrity_or_migrate(
    dir: &Path,
    source_sri: &str,
) -> Result<VerifiedObjectIntegrity, LpmError> {
    match verified_source_object_integrity(dir, source_sri).map(VerifiedObjectIntegrity::new) {
        Ok(digest) => Ok(digest),
        Err(source_err) => {
            match try_migrate_legacy_tree_object_integrity_to_source(dir, source_sri) {
                Ok(Some(digest)) => Ok(digest),
                Ok(None) => Err(source_err),
                Err(migration_err) => Err(migration_err),
            }
        }
    }
}

pub(crate) fn migrate_legacy_tree_object_integrity_to_source(
    dir: &Path,
    source_sri: &str,
    legacy_integrity: &str,
    actual: &TreeIntegrities,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    if legacy_integrity != actual.content {
        return Ok(None);
    }
    let migrated = source_object_integrity(source_sri);
    rewrite_object_identity(dir, &migrated, actual)?;
    Ok(Some(VerifiedObjectIntegrity::new(migrated)))
}

pub(crate) fn verified_tree_object_integrity_or_migrate(
    dir: &Path,
    source_sri: &str,
) -> Result<VerifiedObjectIntegrity, LpmError> {
    let expected = read_object_integrity(dir)?;
    let is_source_identity = expected == source_object_integrity(source_sri);
    if !is_source_identity && object_tree_snapshot_matches(dir, &expected)? {
        return Ok(VerifiedObjectIntegrity::new(expected));
    }
    if let Some(digest) = try_migrate_source_object_integrity_to_tree(dir, source_sri, &expected)? {
        return Ok(digest);
    }
    if is_source_identity {
        return Err(LpmError::Store(format!(
            "virtual-store object at {} lacks a tree integrity baseline for tree policy",
            dir.display()
        )));
    }
    let actual = compute_tree_integrities_matching_expected(dir, &expected)?;
    if expected == actual.content {
        rewrite_object_tree_snapshot_best_effort(dir, &actual);
        return Ok(VerifiedObjectIntegrity::new(expected));
    }
    Err(LpmError::Store(format!(
        "virtual-store object integrity mismatch at {}: expected {expected}, actual {}",
        dir.display(),
        actual.content
    )))
}

/// Object dir is complete iff the package root and the object's identity
/// are present: `.integrity` and `.lpm-object-integrity` in its tree, or,
/// for an object whose tree holds neither, its record. This is a cheap
/// crash-recovery predicate; callers that will reuse the object must also
/// validate the active integrity policy.
pub(crate) fn is_complete_object_dir(dir: &Path) -> bool {
    if !is_real_directory(dir) || !is_regular_file_no_symlink(&dir.join("package.json")) {
        return false;
    }
    match std::fs::symlink_metadata(dir.join(OBJECT_INTEGRITY_FILENAME)) {
        Ok(metadata) => {
            metadata.file_type().is_file() && is_regular_file_no_symlink(&dir.join(".integrity"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => has_object_record(dir),
        Err(_) => false,
    }
}

/// Whether `dir` keeps its identity in its own tree, as every object an
/// earlier release wrote does, rather than in a record beside it.
pub(crate) fn object_identity_is_in_tree(dir: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(dir.join(OBJECT_INTEGRITY_FILENAME)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn object_has_identity(dir: &Path) -> bool {
    object_has_identity_no_symlink(dir)
}

pub(crate) fn object_has_identity_no_symlink(dir: &Path) -> bool {
    is_regular_file_no_symlink(&dir.join(OBJECT_INTEGRITY_FILENAME)) || has_object_record(dir)
}

/// The tree snapshot an object keeps of itself, wherever it keeps its
/// identity.
pub(crate) fn read_object_tree_snapshot(dir: &Path) -> Option<TreeSnapshot> {
    if object_identity_is_in_tree(dir) {
        read_tree_snapshot(dir)
    } else {
        read_object_record(dir).map(|record| record.tree_snapshot)
    }
}

/// The SRI of the tarball an object was extracted from: its `.integrity`
/// when it keeps its identity in its tree, otherwise its record's.
/// `Ok(None)` when the object has none.
pub(crate) fn read_object_source_sri(
    dir: &Path,
) -> Result<Option<String>, lpm_common::BoundedReadError> {
    if !object_identity_is_in_tree(dir) {
        return Ok(read_object_record(dir).map(|record| record.source_sri));
    }
    match lpm_common::read_text_file_capped_nofollow(
        &dir.join(".integrity"),
        OBJECT_SOURCE_SRI_MAX_BYTES,
    ) {
        Ok(source_sri) => Ok(Some(source_sri.trim().to_owned())),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

fn object_adopt_lock_path_for_dir(dir: &Path) -> Option<PathBuf> {
    let objects_dir = dir.parent()?;
    if objects_dir.file_name() != Some(std::ffi::OsStr::new("objects")) {
        return None;
    }
    let store_root = objects_dir.parent()?;
    let segment = dir.file_name()?.to_str()?;
    Some(
        store_root
            .join("build-entry-locks")
            .join(format!("adopt-{segment}.lock")),
    )
}

enum AdoptEvictionLock {
    Acquired(lpm_common::SingleFileExclusiveLockHandle),
    NotApplicable,
    ContendedOrReadOnly,
}

/// Non-blocking exclusive acquisition of the cross-process `adopt-<segment>.lock`
/// for coordinating completeness-failure eviction with concurrent publishers,
/// adopters, and `--force` replacers. Non-blocking acquisition preserves
/// deadlock freedom even when called while holding `object_move_lock(sri).read()`
/// or a shared `adopt-<segment>.lock`. On read-only stores or when contended,
/// returns `ContendedOrReadOnly` without `chmod`ing directories or creating
/// lock files.
fn try_acquire_object_adopt_exclusive_lock_for_eviction(dir: &Path) -> AdoptEvictionLock {
    let Some(lock_path) = object_adopt_lock_path_for_dir(dir) else {
        return AdoptEvictionLock::NotApplicable;
    };
    let Some(objects_dir) = dir.parent() else {
        return AdoptEvictionLock::ContendedOrReadOnly;
    };
    if super::fs_util::path_is_on_readonly_filesystem(objects_dir) {
        return AdoptEvictionLock::ContendedOrReadOnly;
    }
    let Some(locks_root) = lock_path.parent() else {
        return AdoptEvictionLock::ContendedOrReadOnly;
    };
    #[cfg(unix)]
    {
        if !super::store::dir_writable_for_current_user(objects_dir, false) {
            return AdoptEvictionLock::ContendedOrReadOnly;
        }
        let locks_writable = match std::fs::symlink_metadata(locks_root) {
            Ok(meta) => {
                super::store::dir_writable_for_current_user_with_meta(locks_root, &meta, false)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => locks_root
                .parent()
                .is_some_and(|root| super::store::dir_writable_for_current_user(root, true)),
            Err(_) => false,
        };
        if !locks_writable {
            return AdoptEvictionLock::ContendedOrReadOnly;
        }
    }
    if super::fs_util::ensure_store_tier_dir_locked_once(locks_root).is_err() {
        return AdoptEvictionLock::ContendedOrReadOnly;
    }
    let Ok(file) = lpm_common::open_lock_file_nofollow(&lock_path) else {
        return AdoptEvictionLock::ContendedOrReadOnly;
    };
    match lpm_common::try_acquire_single_file_exclusive_lock_from_file(file) {
        Ok(Some(handle)) => AdoptEvictionLock::Acquired(handle),
        Ok(None) | Err(_) => AdoptEvictionLock::ContendedOrReadOnly,
    }
}

/// Evicts an incomplete/truncated object directory ONLY after acquiring the
/// cross-process `adopt-<segment>.lock` exclusively (non-blocking) and
/// confirming under that lock that `dir` still has the exact directory identity
/// observed during the completeness walk. Returns `Ok(true)` iff evicted, or
/// `Ok(false)` if another process replaced the object, holds the adopt lock,
/// or the store is read-only.
pub(crate) fn evict_incomplete_object_if_identity_matches(
    dir: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] walked_root_identity: (u64, u64),
    context: &str,
) -> Result<bool, LpmError> {
    let _adopt_guard = match try_acquire_object_adopt_exclusive_lock_for_eviction(dir) {
        AdoptEvictionLock::Acquired(handle) => Some(handle),
        AdoptEvictionLock::NotApplicable => None,
        AdoptEvictionLock::ContendedOrReadOnly => return Ok(false),
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !super::tree_hash::root_dir_identity_matches(dir, walked_root_identity) {
        return Ok(false);
    }
    tracing::warn!(
        target = %dir.display(),
        "virtual store: evicting incomplete or truncated store object {context}"
    );
    remove_unusable_object_dir(dir, context)?;
    drop(_adopt_guard);
    Ok(true)
}

/// Acquire the shared cross-process `adopt-<segment>.lock` so `ObjectRecord`
/// identity/snapshot rewrites called under read-locked validation paths (which
/// may already hold a shared adopt lock) never self-deadlock while still
/// mutually excluding exclusive writers (`try_backfill_manifest_name_locked`,
/// `backfill_security_cache_if_enabled`, `try_adopt`, `force_reverify`).
fn acquire_object_adopt_shared_lock_for_dir(
    dir: &Path,
) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
    let Some(lock_path) = object_adopt_lock_path_for_dir(dir) else {
        return Ok(None);
    };
    if let Some(parent) = lock_path.parent() {
        super::fs_util::ensure_store_tier_dir_locked_once(parent).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store build-entry locks dir: {error}"
            ))
        })?;
    }
    lpm_common::acquire_single_file_shared_lock(lock_path).map(Some)
}

/// Rewrite a published object's policy identity and tree snapshot where
/// the object keeps them.
fn rewrite_object_identity(
    dir: &Path,
    object_integrity: &str,
    actual: &TreeIntegrities,
) -> Result<(), LpmError> {
    if object_identity_is_in_tree(dir) {
        write_object_integrity_content(dir, object_integrity)?;
        return write_tree_snapshot(dir, actual);
    }
    let _adopt_lock = match acquire_object_adopt_shared_lock_for_dir(dir) {
        Ok(lock) => lock,
        Err(error) => {
            tracing::debug!(
                target = %dir.display(),
                "virtual store: skipping object identity rewrite because adopt lock is unavailable: {error}"
            );
            return Ok(());
        }
    };
    let mut record = read_object_record(dir).ok_or_else(|| {
        LpmError::Store(format!(
            "virtual-store object record is missing or invalid at {}",
            dir.display()
        ))
    })?;
    record.object_integrity = object_integrity.to_owned();
    record.tree_snapshot = TreeSnapshot::of_object_tree(actual);
    replace_object_record(dir, &record)
}

fn rewrite_object_tree_snapshot_best_effort(dir: &Path, integrities: &TreeIntegrities) {
    let result = if object_identity_is_in_tree(dir) {
        write_tree_snapshot(dir, integrities)
    } else {
        let adopt_lock = match acquire_object_adopt_shared_lock_for_dir(dir) {
            Ok(lock) => lock,
            Err(_) => return,
        };
        let res = match read_object_record(dir) {
            Some(mut record) => {
                record.tree_snapshot = TreeSnapshot::of_object_tree(integrities);
                replace_object_record(dir, &record)
            }
            None => Ok(()),
        };
        drop(adopt_lock);
        res
    };
    if let Err(error) = result {
        tracing::debug!(
            target = %dir.display(),
            "virtual store: failed to refresh object tree snapshot: {error}"
        );
    }
}

pub(crate) fn is_real_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata))
}

pub(crate) fn is_regular_file_no_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

pub(crate) fn object_metadata_dir(dir: &Path) -> Result<PathBuf, LpmError> {
    let parent = dir.parent().ok_or_else(|| {
        LpmError::Store(format!(
            "virtual-store object dir has no parent for metadata path: {}",
            dir.display()
        ))
    })?;
    let name = dir.file_name().ok_or_else(|| {
        LpmError::Store(format!(
            "virtual-store object dir has no filename for metadata path: {}",
            dir.display()
        ))
    })?;
    Ok(parent.join(OBJECT_METADATA_DIR).join(name))
}

pub(crate) fn local_source_sentinel_path(dir: &Path) -> Result<PathBuf, LpmError> {
    Ok(object_metadata_dir(dir)?.join(LOCAL_SOURCE_OBJECT_SENTINEL))
}

pub(crate) fn has_local_source_sentinel(dir: &Path) -> bool {
    match local_source_sentinel_path(dir) {
        Ok(path) => is_regular_file_no_symlink(&path),
        Err(_) => false,
    }
}

pub(crate) fn remove_object_metadata_dir_best_effort(object_dir: &Path) {
    if let Ok(metadata_dir) = object_metadata_dir(object_dir)
        && parent_is_real_dir(&metadata_dir)
    {
        let _ = std::fs::remove_dir_all(metadata_dir);
    }
}

/// Whether the directory holding `path` is a real directory, not a link or
/// junction that would lead a read or removal beneath it out of the store.
pub(crate) fn parent_is_real_dir(path: &Path) -> bool {
    path.parent().is_some_and(|dir| {
        std::fs::symlink_metadata(dir).is_ok_and(|metadata| {
            metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)
        })
    })
}

pub(crate) fn source_policy_uses_source_integrity(
    dir: &Path,
    policy: ObjectIntegrityPolicy,
) -> bool {
    matches!(policy, ObjectIntegrityPolicy::Source) && !has_local_source_sentinel(dir)
}

/// Keeps the store tier holding the entry `dir` to its owner, once per
/// process, before anything in it is reused: an earlier release may have
/// left the tier open to other accounts, and what it holds is readable
/// through it. `tier` names the tier in the error.
///
/// On read-only shared caches (on Unix: `0555`/`0500` user-owned, root-owned
/// non-group/world-writable, or `EROFS` mounts; on non-Unix: read-only
/// filesystems only), validates ancestors beneath `LPM_HOME` and refuses
/// symlinks (except a single verified user-owned `store` or `store/v2` link),
/// world-writable directories, and non-`EROFS` group-writable or other-user
/// writable directories while memoizing read-only reuse without requiring
/// `chmod` permissions.
pub(crate) fn harden_tier_of(dir: &Path, tier: &str) -> Result<(), LpmError> {
    let Some(parent) = dir.parent() else {
        return Ok(());
    };
    super::fs_util::harden_store_tier_once_or_readonly(parent).map_err(|error| {
        LpmError::Store(format!(
            "failed to keep the virtual-store {tier} dir private: {error}"
        ))
    })
}

pub(crate) fn object_dir_is_reusable_or_remove(
    dir: &Path,
    context: &str,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
) -> Result<bool, LpmError> {
    Ok(object_integrity_or_remove(dir, context, source_sri, policy)?.is_some())
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedObjectDetails {
    pub(crate) integrity: VerifiedObjectIntegrity,
    pub(crate) readonly_files: bool,
    pub(crate) clean_package_root: bool,
    pub(crate) no_optional_peers: bool,
    pub(crate) no_lifecycle_scripts: bool,
    pub(crate) manifest_identity: super::object_record::WarmManifestIdentity,
    pub(crate) pending_manifest_identity_backfill:
        Option<super::object_record::PendingManifestIdentityBackfill>,
    pub(crate) pending_timestamp_refresh: Option<super::object_record::PendingTimestampRefresh>,
    pub(crate) expected_file_count: Option<u64>,
    pub(crate) expected_total_bytes: Option<u64>,
    pub(crate) loaded_from_disk_sidecar: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ObjectValidationHints {
    /// Caller already confirmed `dir` is a real non-symlink directory via `symlink_metadata`.
    pub(crate) dir_verified_real: bool,
    /// Caller already captured `dir`'s mtime (Unix nanos) from `symlink_metadata`.
    pub(crate) dir_mtime_nanos: Option<i128>,
    /// Caller already captured `dir`'s ctime (Unix nanos) from `symlink_metadata`.
    pub(crate) dir_ctime_nanos: Option<i128>,
    /// Caller already captured `dir`'s inode number (Unix) from `symlink_metadata`.
    pub(crate) dir_ino: Option<u64>,
    /// Caller already captured `dir`'s link count (Unix) from `symlink_metadata`.
    pub(crate) dir_nlink: Option<u64>,
    /// Caller already captured whether `dir` has owner write bit (`0o200`).
    pub(crate) dir_owner_writable: Option<bool>,
    /// Caller already ran `harden_tier_of(dir, "objects")` for this store root.
    pub(crate) tier_already_hardened: bool,
    /// Caller already verified `objects/.lpm-object-meta` is a real directory.
    pub(crate) meta_parent_verified: bool,
    /// Cached open directory fd for `objects/.lpm-object-meta`.
    #[cfg(unix)]
    pub(crate) meta_dir_fd: Option<std::os::fd::RawFd>,
    /// Advisory `ObjectRecord` preloaded from `objects/.lpm-object-meta/.index`.
    /// Any anchor drift or verification failure transparently retries against
    /// the authoritative per-object `<sri>.json` file on disk.
    pub(crate) indexed_record: Option<super::object_record::ObjectRecord>,
}

fn metadata_mtime_nanos(meta: &std::fs::Metadata) -> Option<i128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i128::try_from(d.as_nanos()).ok())
}

#[cfg(unix)]
fn metadata_ino_and_nlink(meta: &std::fs::Metadata) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt as _;
    (Some(meta.ino()), Some(meta.nlink()))
}

#[cfg(not(unix))]
fn metadata_ino_and_nlink(_meta: &std::fs::Metadata) -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn metadata_ino(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn metadata_ino(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

pub(crate) fn object_integrity_with_flags_or_remove_with_timings(
    dir: &Path,
    context: &str,
    source_sri: &str,
    timings: &mut ReusableObjectCheckTimings,
    policy: ObjectIntegrityPolicy,
    hints: ObjectValidationHints,
) -> Result<Option<VerifiedObjectDetails>, LpmError> {
    let mut hints = hints;
    if !hints.tier_already_hardened {
        harden_tier_of(dir, "objects")?;
        hints.tier_already_hardened = true;
    }
    let indexed_candidate = hints.indexed_record.take().filter(|rec| {
        rec.source_sri == source_sri
            && rec.is_valid()
            && rec.expected_file_count.is_some()
            && rec.expected_total_bytes.is_some()
            && all_expected_anchors_present(
                rec.object_dir_mtime_nanos,
                rec.object_dir_ctime_nanos,
                rec.object_dir_ino,
                rec.object_dir_nlink,
                rec.package_json_ino,
                rec.package_json_mtime_nanos,
            )
    });
    let used_indexed_record =
        matches!(policy, ObjectIntegrityPolicy::Source) && indexed_candidate.is_some();
    let mut loaded_from_disk_sidecar = false;
    let (uses_source_integrity, preloaded_record) =
        if matches!(policy, ObjectIntegrityPolicy::Source) {
            if let Some(record) = indexed_candidate {
                (true, Some(Some(record)))
            } else {
                let record = {
                    #[cfg(unix)]
                    {
                        match hints.meta_dir_fd {
                            Some(fd) => {
                                super::object_record::read_object_record_from_meta_dir_fd(fd, dir)
                            }
                            None => read_object_record_with_parent_check(
                                dir,
                                !hints.meta_parent_verified,
                            ),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        read_object_record_with_parent_check(dir, !hints.meta_parent_verified)
                    }
                };
                if let Some(rec) = record {
                    loaded_from_disk_sidecar = true;
                    (true, Some(Some(rec)))
                } else {
                    // Always verify the local-source sentinel when no ObjectRecord exists so
                    // local-source snapshots can never be promoted to Source integrity.
                    (!has_local_source_sentinel(dir), Some(None))
                }
            }
        } else {
            (false, None)
        };
    if uses_source_integrity {
        let complete_check_start = std::time::Instant::now();
        let (
            dir_ok,
            observed_dir_mtime_nanos,
            observed_dir_ctime_nanos,
            observed_dir_ino,
            observed_dir_nlink,
            object_dir_owner_writable,
        ) = if hints.dir_verified_real {
            (
                true,
                hints.dir_mtime_nanos,
                hints.dir_ctime_nanos,
                hints.dir_ino,
                hints.dir_nlink,
                hints.dir_owner_writable.unwrap_or(false),
            )
        } else {
            match std::fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) => {
                    let (ino, nlink) = metadata_ino_and_nlink(&meta);
                    #[cfg(unix)]
                    let owner_writable = {
                        use std::os::unix::fs::PermissionsExt as _;
                        (meta.permissions().mode() & 0o200) != 0
                    };
                    #[cfg(not(unix))]
                    let owner_writable = false;
                    (
                        true,
                        metadata_mtime_nanos(&meta),
                        metadata_ctime_nanos(&meta),
                        ino,
                        nlink,
                        owner_writable,
                    )
                }
                _ => (false, None, None, None, None, false),
            }
        };
        let mut probe = PathBuf::with_capacity(dir.as_os_str().len() + 16);
        probe.push(dir);
        probe.push("package.json");
        let pkg_json_meta = if dir_ok {
            std::fs::symlink_metadata(&probe)
                .ok()
                .filter(|meta| meta.file_type().is_file())
        } else {
            None
        };
        let has_pkg_json = pkg_json_meta.is_some();
        #[cfg(target_os = "linux")]
        let pkg_json_readonly = pkg_json_meta.as_ref().map(|meta| {
            use std::os::unix::fs::PermissionsExt as _;
            (meta.permissions().mode() & 0o222) == 0
        });
        #[cfg(not(target_os = "linux"))]
        let pkg_json_readonly: Option<bool> = None;
        timings.complete_check_ms = timings
            .complete_check_ms
            .saturating_add(complete_check_start.elapsed().as_millis());
        if !has_pkg_json {
            let remove_start = std::time::Instant::now();
            remove_unusable_object_dir(dir, context)?;
            timings.removed_count = timings.removed_count.saturating_add(1);
            timings.remove_ms = timings
                .remove_ms
                .saturating_add(remove_start.elapsed().as_millis());
            return Ok(None);
        }
        timings.object_sidecar_read_count = timings.object_sidecar_read_count.saturating_add(1);
        let sidecar_start = std::time::Instant::now();
        let now_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i128::try_from(d.as_nanos()).ok());
        let dir_mtime_recent = match (now_nanos, observed_dir_mtime_nanos) {
            (Some(now), Some(mtime)) => now.saturating_sub(mtime) < 2_000_000_000,
            _ => true,
        };
        let result = verified_source_object_integrity_with_flags(
            dir,
            source_sri,
            !hints.meta_parent_verified,
            dir_mtime_recent,
            preloaded_record,
            #[cfg(unix)]
            hints.meta_dir_fd,
        );
        timings.object_sidecar_read_ms = timings
            .object_sidecar_read_ms
            .saturating_add(sidecar_start.elapsed().as_millis());
        return match result {
            Ok((
                digest,
                mut readonly_files,
                clean_package_root,
                no_optional_peers,
                no_lifecycle_scripts,
                manifest_identity,
                pending_manifest_identity_backfill,
                completeness,
            )) => {
                let mut pending_timestamp_refresh = None;
                let mut clear_readonly_files = false;
                #[cfg(target_os = "linux")]
                let mut structural_walk_verified_readonly = false;
                #[cfg(not(target_os = "linux"))]
                let structural_walk_verified_readonly = false;
                if let Some((expected_files, expected_bytes)) = completeness
                    .expected_file_count
                    .zip(completeness.expected_total_bytes)
                {
                    let dir_mtime_drifted = completeness
                        .object_dir_mtime_nanos
                        .zip(observed_dir_mtime_nanos)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let dir_ctime_drifted = completeness
                        .object_dir_ctime_nanos
                        .zip(observed_dir_ctime_nanos)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let dir_ino_drifted = completeness
                        .object_dir_ino
                        .zip(observed_dir_ino)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let dir_nlink_drifted = completeness
                        .object_dir_nlink
                        .zip(observed_dir_nlink)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let observed_pkg_ino = pkg_json_meta.as_ref().and_then(metadata_ino);
                    let observed_pkg_mtime_nanos =
                        pkg_json_meta.as_ref().and_then(metadata_mtime_nanos);
                    let pkg_ino_drifted = completeness
                        .package_json_ino
                        .zip(observed_pkg_ino)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let pkg_mtime_drifted = completeness
                        .package_json_mtime_nanos
                        .zip(observed_pkg_mtime_nanos)
                        .is_some_and(|(recorded, observed)| recorded != observed);
                    let any_anchor_drifted = dir_mtime_drifted
                        || dir_ctime_drifted
                        || dir_ino_drifted
                        || dir_nlink_drifted
                        || pkg_ino_drifted
                        || pkg_mtime_drifted;
                    if used_indexed_record && any_anchor_drifted {
                        return object_integrity_with_flags_or_remove_with_timings(
                            dir, context, source_sri, timings, policy, hints,
                        );
                    }
                    let anchors_present = all_expected_anchors_present(
                        completeness.object_dir_mtime_nanos,
                        completeness.object_dir_ctime_nanos,
                        completeness.object_dir_ino,
                        completeness.object_dir_nlink,
                        completeness.package_json_ino,
                        completeness.package_json_mtime_nanos,
                    );
                    let skipped_in_tree_probe = !dir_mtime_recent
                        && (completeness.no_in_tree_markers || clean_package_root)
                        && anchors_present;
                    if any_anchor_drifted
                        && skipped_in_tree_probe
                        && validate_optional_in_tree_integrity_sidecar(dir, &digest).is_err()
                    {
                        let remove_start = std::time::Instant::now();
                        remove_unusable_object_dir(dir, context)?;
                        timings.removed_count = timings.removed_count.saturating_add(1);
                        timings.remove_ms = timings
                            .remove_ms
                            .saturating_add(remove_start.elapsed().as_millis());
                        return Ok(None);
                    }
                    if trust_restored_store_enabled(policy) || any_anchor_drifted {
                        let (status, all_files_readonly) = if readonly_files {
                            super::tree_hash::verify_object_structural_completeness_checking_readonly(
                                dir,
                                expected_files,
                                expected_bytes,
                            )?
                        } else {
                            (
                                super::tree_hash::verify_object_structural_completeness(
                                    dir,
                                    expected_files,
                                    expected_bytes,
                                )?,
                                false,
                            )
                        };
                        match status {
                            super::tree_hash::StructuralCompleteness::Complete => {
                                if readonly_files && !all_files_readonly {
                                    if used_indexed_record {
                                        return object_integrity_with_flags_or_remove_with_timings(
                                            dir, context, source_sri, timings, policy, hints,
                                        );
                                    }
                                    readonly_files = false;
                                    clear_readonly_files = true;
                                }
                                #[cfg(target_os = "linux")]
                                if readonly_files
                                    && all_files_readonly
                                    && !trust_restored_store_enabled(policy)
                                    && pkg_json_readonly == Some(true)
                                {
                                    structural_walk_verified_readonly = true;
                                }
                            }
                            super::tree_hash::StructuralCompleteness::Incomplete {
                                #[cfg(any(target_os = "linux", target_os = "macos"))]
                                walked_root_identity,
                            } => {
                                if used_indexed_record {
                                    return object_integrity_with_flags_or_remove_with_timings(
                                        dir, context, source_sri, timings, policy, hints,
                                    );
                                }
                                let remove_start = std::time::Instant::now();
                                let evicted = evict_incomplete_object_if_identity_matches(
                                    dir,
                                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                                    walked_root_identity,
                                    context,
                                )?;
                                if evicted {
                                    timings.removed_count = timings.removed_count.saturating_add(1);
                                    timings.remove_ms = timings
                                        .remove_ms
                                        .saturating_add(remove_start.elapsed().as_millis());
                                }
                                return Ok(None);
                            }
                            super::tree_hash::StructuralCompleteness::ConcurrentlySwapped => {
                                return Ok(None);
                            }
                        }
                        if (any_anchor_drifted || clear_readonly_files)
                            && let Some(expected_record) = read_object_record(dir)
                            && expected_record.source_sri == source_sri
                        {
                            pending_timestamp_refresh =
                                Some(super::object_record::PendingTimestampRefresh {
                                    expected_record,
                                    object_dir_mtime_nanos: observed_dir_mtime_nanos,
                                    object_dir_ctime_nanos: observed_dir_ctime_nanos,
                                    object_dir_ino: observed_dir_ino,
                                    object_dir_nlink: observed_dir_nlink,
                                    package_json_ino: observed_pkg_ino,
                                    package_json_mtime_nanos: observed_pkg_mtime_nanos,
                                    clear_readonly_files,
                                });
                        }
                    }
                }
                Ok(Some(VerifiedObjectDetails {
                    integrity: VerifiedObjectIntegrity::new_source(digest)
                        .with_warm_hints(
                            structural_walk_verified_readonly,
                            object_dir_owner_writable,
                            completeness.has_bundled_node_modules,
                        )
                        .with_manifest_hints(
                            pkg_json_readonly,
                            completeness.optional_peer_names,
                            completeness.has_bin,
                        ),
                    readonly_files,
                    clean_package_root,
                    no_optional_peers,
                    no_lifecycle_scripts,
                    manifest_identity,
                    pending_manifest_identity_backfill,
                    pending_timestamp_refresh,
                    expected_file_count: completeness.expected_file_count,
                    expected_total_bytes: completeness.expected_total_bytes,
                    loaded_from_disk_sidecar,
                }))
            }
            Err(err) => {
                if used_indexed_record {
                    return object_integrity_with_flags_or_remove_with_timings(
                        dir, context, source_sri, timings, policy, hints,
                    );
                }
                if !object_has_identity(dir) {
                    let remove_start = std::time::Instant::now();
                    remove_unusable_object_dir(dir, context)?;
                    timings.removed_count = timings.removed_count.saturating_add(1);
                    timings.remove_ms = timings
                        .remove_ms
                        .saturating_add(remove_start.elapsed().as_millis());
                    return Ok(None);
                }
                if !has_local_source_sentinel(dir) {
                    match try_migrate_legacy_tree_object_integrity_to_source_with_timings(
                        dir, source_sri, timings,
                    ) {
                        Ok(Some(digest)) => {
                            let (
                                readonly_files,
                                clean_package_root,
                                no_optional_peers,
                                no_lifecycle_scripts,
                                manifest_identity,
                                pending_manifest_identity_backfill,
                                expected_file_count,
                                expected_total_bytes,
                            ) = if object_identity_is_in_tree(dir) {
                                let (manifest_name, manifest_version) =
                                    super::store::read_manifest_identity_from_dir(dir);
                                (
                                    false,
                                    false,
                                    false,
                                    false,
                                    super::object_record::WarmManifestIdentity {
                                        manifest_name,
                                        manifest_version,
                                        verified_for: Vec::new(),
                                    },
                                    None,
                                    None,
                                    None,
                                )
                            } else {
                                read_object_record(dir).map_or(
                                    (
                                        false,
                                        false,
                                        false,
                                        false,
                                        super::object_record::WarmManifestIdentity::default(),
                                        None,
                                        None,
                                        None,
                                    ),
                                    |r| {
                                        let readonly_files = r.readonly_files;
                                        let clean_package_root = r.clean_package_root;
                                        let no_optional_peers = r.no_optional_peers;
                                        let no_lifecycle_scripts = r.no_lifecycle_scripts;
                                        let expected_file_count = r.expected_file_count;
                                        let expected_total_bytes = r.expected_total_bytes;
                                        let (manifest_identity, pending_backfill) =
                                            super::object_record::resolve_store_record_manifest_identity_read_only(
                                                dir, r,
                                            );
                                        (
                                            readonly_files,
                                            clean_package_root,
                                            no_optional_peers,
                                            no_lifecycle_scripts,
                                            manifest_identity,
                                            pending_backfill,
                                            expected_file_count,
                                            expected_total_bytes,
                                        )
                                    },
                                )
                            };
                            return Ok(Some(VerifiedObjectDetails {
                                integrity: VerifiedObjectIntegrity::new_source(digest.digest),
                                readonly_files,
                                clean_package_root,
                                no_optional_peers,
                                no_lifecycle_scripts,
                                manifest_identity,
                                pending_manifest_identity_backfill,
                                pending_timestamp_refresh: None,
                                expected_file_count,
                                expected_total_bytes,
                                loaded_from_disk_sidecar: false,
                            }));
                        }
                        Ok(None) => {}
                        Err(migration_err) => {
                            tracing::warn!(
                                target = %dir.display(),
                                "virtual store: treating object as unusable {context}: {migration_err}"
                            );
                            let remove_start = std::time::Instant::now();
                            remove_unusable_object_dir(dir, context)?;
                            timings.removed_count = timings.removed_count.saturating_add(1);
                            timings.remove_ms = timings
                                .remove_ms
                                .saturating_add(remove_start.elapsed().as_millis());
                            return Ok(None);
                        }
                    }
                }
                tracing::warn!(
                    target = %dir.display(),
                    "virtual store: treating object as unusable {context}: {err}"
                );
                let remove_start = std::time::Instant::now();
                remove_unusable_object_dir(dir, context)?;
                timings.removed_count = timings.removed_count.saturating_add(1);
                timings.remove_ms = timings
                    .remove_ms
                    .saturating_add(remove_start.elapsed().as_millis());
                Ok(None)
            }
        };
    }
    let complete_check_start = std::time::Instant::now();
    let complete = is_complete_object_dir(dir);
    timings.complete_check_ms = timings
        .complete_check_ms
        .saturating_add(complete_check_start.elapsed().as_millis());
    if !complete {
        let remove_start = std::time::Instant::now();
        remove_unusable_object_dir(dir, context)?;
        timings.removed_count = timings.removed_count.saturating_add(1);
        timings.remove_ms = timings
            .remove_ms
            .saturating_add(remove_start.elapsed().as_millis());
        return Ok(None);
    }
    match verified_tree_object_integrity_or_migrate_with_timings(dir, source_sri, timings) {
        Ok(digest) => {
            let (
                readonly_files,
                clean_package_root,
                no_optional_peers,
                no_lifecycle_scripts,
                manifest_identity,
                pending_manifest_identity_backfill,
                expected_file_count,
                expected_total_bytes,
            ) = if object_identity_is_in_tree(dir) {
                let (manifest_name, manifest_version) =
                    super::store::read_manifest_identity_from_dir(dir);
                (
                    false,
                    false,
                    false,
                    false,
                    super::object_record::WarmManifestIdentity {
                        manifest_name,
                        manifest_version,
                        verified_for: Vec::new(),
                    },
                    None,
                    None,
                    None,
                )
            } else {
                read_object_record_with_parent_check(dir, !hints.meta_parent_verified).map_or(
                    (
                        false,
                        false,
                        false,
                        false,
                        super::object_record::WarmManifestIdentity::default(),
                        None,
                        None,
                        None,
                    ),
                    |r| {
                        let readonly_files = r.readonly_files;
                        let clean_package_root = r.clean_package_root;
                        let no_optional_peers = r.no_optional_peers;
                        let no_lifecycle_scripts = r.no_lifecycle_scripts;
                        let expected_file_count = r.expected_file_count;
                        let expected_total_bytes = r.expected_total_bytes;
                        let (manifest_identity, pending_backfill) =
                            super::object_record::resolve_store_record_manifest_identity_read_only(
                                dir, r,
                            );
                        (
                            readonly_files,
                            clean_package_root,
                            no_optional_peers,
                            no_lifecycle_scripts,
                            manifest_identity,
                            pending_backfill,
                            expected_file_count,
                            expected_total_bytes,
                        )
                    },
                )
            };
            Ok(Some(VerifiedObjectDetails {
                integrity: VerifiedObjectIntegrity::new_tree(digest.digest),
                readonly_files,
                clean_package_root,
                no_optional_peers,
                no_lifecycle_scripts,
                manifest_identity,
                pending_manifest_identity_backfill,
                pending_timestamp_refresh: None,
                expected_file_count,
                expected_total_bytes,
                loaded_from_disk_sidecar: false,
            }))
        }
        Err(err) => {
            if source_object_lacks_tree_baseline(dir, source_sri).unwrap_or(false) {
                return Ok(None);
            }
            tracing::warn!(
                target = %dir.display(),
                "virtual store: treating object as unusable {context}: {err}"
            );
            let remove_start = std::time::Instant::now();
            remove_unusable_object_dir(dir, context)?;
            timings.removed_count = timings.removed_count.saturating_add(1);
            timings.remove_ms = timings
                .remove_ms
                .saturating_add(remove_start.elapsed().as_millis());
            Ok(None)
        }
    }
}

pub(crate) fn object_integrity_or_remove(
    dir: &Path,
    context: &str,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    harden_tier_of(dir, "objects")?;
    if !is_complete_object_dir(dir) {
        remove_unusable_object_dir(dir, context)?;
        return Ok(None);
    }
    if source_policy_uses_source_integrity(dir, policy) {
        return match verified_source_object_integrity_or_migrate(dir, source_sri) {
            Ok(digest) => Ok(Some(digest)),
            Err(err) => {
                tracing::warn!(
                    target = %dir.display(),
                    "virtual store: treating object as unusable {context}: {err}"
                );
                remove_unusable_object_dir(dir, context)?;
                Ok(None)
            }
        };
    }
    match verified_tree_object_integrity_or_migrate(dir, source_sri) {
        Ok(digest) => Ok(Some(digest)),
        Err(err) => {
            if source_object_lacks_tree_baseline(dir, source_sri).unwrap_or(false) {
                return Ok(None);
            }
            tracing::warn!(
                target = %dir.display(),
                "virtual store: treating object as unusable {context}: {err}"
            );
            remove_unusable_object_dir(dir, context)?;
            Ok(None)
        }
    }
}

pub(crate) fn remove_unusable_object_dir(dir: &Path, context: &str) -> Result<(), LpmError> {
    remove_unusable_object_dir_inner(dir, context, true)
}

pub(crate) fn remove_unusable_object_dir_quiet(dir: &Path, context: &str) -> Result<(), LpmError> {
    remove_unusable_object_dir_inner(dir, context, false)
}

pub(crate) fn remove_unusable_object_dir_inner(
    dir: &Path,
    context: &str,
    warn: bool,
) -> Result<(), LpmError> {
    // Drop any advisory metadata index before unlinking the authoritative
    // sidecar so a failed claim/rename can never let a revoked entry pass.
    if let Some(objects_root) = dir.parent() {
        let meta_dir = super::object_meta_index::object_meta_dir_for_objects_root(objects_root);
        super::object_meta_index::remove_object_meta_index_best_effort(&meta_dir);
    }
    // Before the claim: once the dir is claimed, a publish can rename a
    // fresh object into its place, and a later removal would take that
    // object's record.
    remove_object_record_best_effort(dir);
    let claimed_dir = claim_unusable_object_dir(dir, context)?;
    let Some(claimed_dir) = claimed_dir else {
        return Ok(());
    };
    if warn {
        tracing::warn!(
            target = %dir.display(),
            "virtual store: removing incomplete or unverifiable object {context}"
        );
    }
    std::fs::remove_dir_all(&claimed_dir).map_err(|e| {
        LpmError::Store(format!(
            "failed to remove incomplete or unverifiable virtual-store object at {} {context}: {e}",
            dir.display()
        ))
    })?;
    remove_object_metadata_dir_best_effort(dir);
    Ok(())
}

pub(crate) fn claim_unusable_object_dir(
    dir: &Path,
    context: &str,
) -> Result<Option<PathBuf>, LpmError> {
    for _ in 0..8 {
        let claimed_dir = tmp_sibling(dir);
        match std::fs::rename(dir, &claimed_dir) {
            Ok(()) => return Ok(Some(claimed_dir)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(LpmError::Store(format!(
                    "failed to claim incomplete or unverifiable virtual-store object at {} {context}: {e}",
                    dir.display()
                )));
            }
        }
    }
    Err(LpmError::Store(format!(
        "failed to claim incomplete or unverifiable virtual-store object at {} {context}: could not allocate a temporary removal path",
        dir.display()
    )))
}

/// Settle a rename of `tmp_dir` onto `object_dir` that failed: reuse the
/// object already there when it verifies, otherwise replace it. `record` is
/// the record `tmp_dir` was published with: removing the unusable object
/// removes its record too, so it is written again before the retry and
/// settled once the retry wins.
pub(crate) fn finish_object_rename_after_collision(
    tmp_dir: &Path,
    object_dir: &Path,
    source_sri: &str,
    context: &str,
    original_error: std::io::Error,
    policy: ObjectIntegrityPolicy,
    record: Option<&ObjectRecord>,
) -> Result<PathBuf, LpmError> {
    if object_dir.exists() {
        match is_verified_object_dir(object_dir, source_sri, policy) {
            Ok(true) => {
                let _ = std::fs::remove_dir_all(tmp_dir);
                return Ok(object_dir.to_path_buf());
            }
            Ok(false)
                if source_object_lacks_tree_baseline(object_dir, source_sri).unwrap_or(false) =>
            {
                remove_unusable_object_dir_quiet(object_dir, "after rename collision")?;
            }
            Ok(false) => remove_unusable_object_dir(object_dir, "after rename collision")?,
            Err(err) => {
                if source_object_lacks_tree_baseline(object_dir, source_sri).unwrap_or(false) {
                    remove_unusable_object_dir_quiet(object_dir, "after rename collision")?;
                } else {
                    tracing::warn!(
                        target = %object_dir.display(),
                        "virtual store: treating collided object as unusable during {context}: {err}"
                    );
                    remove_unusable_object_dir(object_dir, "after rename collision")?;
                }
            }
        }
        if let Some(record) = record
            && let Err(error) = write_object_record_before_publish(object_dir, record)
        {
            let _ = std::fs::remove_dir_all(tmp_dir);
            return Err(error);
        }
        if let Err(retry_error) = std::fs::rename(tmp_dir, object_dir) {
            let _ = std::fs::remove_dir_all(tmp_dir);
            return Err(LpmError::Store(format!(
                "{context}: failed to replace unusable virtual-store object after rename collision: {retry_error}; original rename error: {original_error}"
            )));
        }
        if let Some(record) = record {
            settle_object_record_after_publish(object_dir, record)?;
        }
        return Ok(object_dir.to_path_buf());
    }

    let _ = std::fs::remove_dir_all(tmp_dir);
    Err(LpmError::Store(format!(
        "{context}: failed to atomically install virtual-store object: {original_error}"
    )))
}

pub(crate) fn is_verified_object_dir(
    dir: &Path,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
) -> Result<bool, LpmError> {
    if !is_complete_object_dir(dir) {
        return Ok(false);
    }
    if source_policy_uses_source_integrity(dir, policy) {
        return verified_source_object_integrity_or_migrate(dir, source_sri).map(|_| true);
    }
    verified_tree_object_integrity_or_migrate(dir, source_sri).map(|_| true)
}

pub(crate) fn verified_source_object_integrity(
    dir: &Path,
    source_sri: &str,
) -> Result<String, LpmError> {
    let expected = source_object_integrity(source_sri);
    let actual = read_object_integrity(dir)?;
    if actual == expected {
        return Ok(actual);
    }
    Err(LpmError::Store(format!(
        "virtual-store object source integrity mismatch at {}: expected {expected}, actual {actual}",
        dir.display()
    )))
}

#[derive(Debug, Clone, Default)]
struct ObjectRecordCompletenessHints {
    expected_file_count: Option<u64>,
    expected_total_bytes: Option<u64>,
    object_dir_mtime_nanos: Option<i128>,
    object_dir_ctime_nanos: Option<i128>,
    object_dir_ino: Option<u64>,
    object_dir_nlink: Option<u64>,
    package_json_ino: Option<u64>,
    package_json_mtime_nanos: Option<i128>,
    has_bundled_node_modules: Option<bool>,
    no_in_tree_markers: bool,
    optional_peer_names: Option<std::sync::Arc<[String]>>,
    has_bin: Option<bool>,
}

type VerifiedObjectIntegrityFlags = (
    String,
    bool,
    bool,
    bool,
    bool,
    super::object_record::WarmManifestIdentity,
    Option<super::object_record::PendingManifestIdentityBackfill>,
    ObjectRecordCompletenessHints,
);

fn verified_source_object_integrity_with_flags(
    dir: &Path,
    source_sri: &str,
    verify_meta_parent: bool,
    probe_in_tree_sidecar: bool,
    preloaded_record: Option<Option<super::object_record::ObjectRecord>>,
    #[cfg(unix)] meta_dir_fd: Option<std::os::fd::RawFd>,
) -> Result<VerifiedObjectIntegrityFlags, LpmError> {
    let expected = source_object_integrity(source_sri);
    let (
        actual,
        readonly_files,
        clean_package_root,
        no_optional_peers,
        no_lifecycle_scripts,
        manifest_identity,
        pending_manifest_identity_backfill,
        completeness,
    ) = read_object_integrity_with_flags(
        dir,
        verify_meta_parent,
        true,
        probe_in_tree_sidecar,
        preloaded_record,
        #[cfg(unix)]
        meta_dir_fd,
    )?;
    if actual == expected {
        return Ok((
            actual,
            readonly_files,
            clean_package_root,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_identity,
            pending_manifest_identity_backfill,
            completeness,
        ));
    }
    Err(LpmError::Store(format!(
        "virtual-store object source integrity mismatch at {}: expected {expected}, actual {actual}",
        dir.display()
    )))
}

pub(crate) fn source_object_lacks_tree_baseline(
    dir: &Path,
    source_sri: &str,
) -> Result<bool, LpmError> {
    let expected = read_object_integrity(dir)?;
    if expected != source_object_integrity(source_sri) {
        return Ok(false);
    }
    Ok(match read_object_tree_snapshot(dir) {
        Some(snapshot) => snapshot.content_integrity == expected,
        None => true,
    })
}

pub(crate) fn object_integrity_for_link(
    dir: &Path,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
) -> Result<String, LpmError> {
    if source_policy_uses_source_integrity(dir, policy) {
        verified_source_object_integrity_or_migrate(dir, source_sri)
            .map(|digest| digest.as_str().to_owned())
    } else {
        verified_tree_object_integrity_or_migrate(dir, source_sri)
            .map(|digest| digest.as_str().to_owned())
    }
}

pub(crate) fn verified_tree_object_integrity_or_migrate_with_timings(
    dir: &Path,
    source_sri: &str,
    timings: &mut ReusableObjectCheckTimings,
) -> Result<VerifiedObjectIntegrity, LpmError> {
    timings.object_sidecar_read_count = timings.object_sidecar_read_count.saturating_add(1);
    let sidecar_start = std::time::Instant::now();
    let expected = read_object_integrity(dir)?;
    timings.object_sidecar_read_ms = timings
        .object_sidecar_read_ms
        .saturating_add(sidecar_start.elapsed().as_millis());
    let is_source_identity = expected == source_object_integrity(source_sri);
    if !is_source_identity && object_tree_snapshot_matches_with_timings(dir, &expected, timings)? {
        return Ok(VerifiedObjectIntegrity::new(expected));
    }
    if let Some(digest) = try_migrate_source_object_integrity_to_tree_with_timings(
        dir, source_sri, &expected, timings,
    )? {
        return Ok(digest);
    }
    if is_source_identity {
        return Err(LpmError::Store(format!(
            "virtual-store object at {} lacks a tree integrity baseline for tree policy",
            dir.display()
        )));
    }
    timings.full_hash_count = timings.full_hash_count.saturating_add(1);
    let full_hash_start = std::time::Instant::now();
    let actual = compute_tree_integrities_matching_expected(dir, &expected)?;
    timings.full_hash_ms = timings
        .full_hash_ms
        .saturating_add(full_hash_start.elapsed().as_millis());
    if expected == actual.content {
        rewrite_object_tree_snapshot_best_effort(dir, &actual);
        return Ok(VerifiedObjectIntegrity::new(expected));
    }
    Err(LpmError::Store(format!(
        "virtual-store object integrity mismatch at {}: expected {expected}, actual {}",
        dir.display(),
        actual.content
    )))
}

pub(crate) fn try_migrate_source_object_integrity_to_tree(
    dir: &Path,
    source_sri: &str,
    expected: &str,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    if expected != source_object_integrity(source_sri) {
        return Ok(None);
    }
    if let Some(snapshot) = read_object_tree_snapshot(dir)
        && snapshot.content_integrity != expected
    {
        if let Some(actual) = current_tree_content_matches_snapshot(dir, &snapshot)? {
            rewrite_object_identity(dir, &actual.content, &actual)?;
            return Ok(Some(VerifiedObjectIntegrity::new(actual.content)));
        }
        return Ok(None);
    }
    Ok(None)
}

pub(crate) fn try_migrate_source_object_integrity_to_tree_with_timings(
    dir: &Path,
    source_sri: &str,
    expected: &str,
    timings: &mut ReusableObjectCheckTimings,
) -> Result<Option<VerifiedObjectIntegrity>, LpmError> {
    if expected != source_object_integrity(source_sri) {
        return Ok(None);
    }
    if let Some(snapshot) = read_object_tree_snapshot(dir)
        && snapshot.content_integrity != expected
    {
        if let Some(actual) =
            current_tree_content_matches_snapshot_with_timings(dir, &snapshot, timings)?
        {
            rewrite_object_identity(dir, &actual.content, &actual)?;
            return Ok(Some(VerifiedObjectIntegrity::new(actual.content)));
        }
        return Ok(None);
    }
    Ok(None)
}

pub(crate) fn current_tree_content_matches_snapshot(
    dir: &Path,
    snapshot: &TreeSnapshot,
) -> Result<Option<TreeIntegrities>, LpmError> {
    let actual = compute_object_tree_integrities_for_schema(dir, snapshot.content_schema())?;
    if actual.content == snapshot.content_integrity {
        Ok(Some(actual))
    } else {
        Ok(None)
    }
}

pub(crate) fn current_tree_content_matches_snapshot_with_timings(
    dir: &Path,
    snapshot: &TreeSnapshot,
    timings: &mut ReusableObjectCheckTimings,
) -> Result<Option<TreeIntegrities>, LpmError> {
    timings.full_hash_count = timings.full_hash_count.saturating_add(1);
    let full_hash_start = std::time::Instant::now();
    let actual = compute_object_tree_integrities_for_schema(dir, snapshot.content_schema())?;
    timings.full_hash_ms = timings
        .full_hash_ms
        .saturating_add(full_hash_start.elapsed().as_millis());
    if actual.content == snapshot.content_integrity {
        Ok(Some(actual))
    } else {
        timings.snapshot_miss_count = timings.snapshot_miss_count.saturating_add(1);
        Ok(None)
    }
}

fn compute_tree_integrities_matching_expected(
    dir: &Path,
    expected: &str,
) -> Result<TreeIntegrities, LpmError> {
    let primary_schema = read_object_tree_snapshot(dir)
        .map_or(TreeContentSchema::SequentialV1, |snapshot| {
            snapshot.content_schema()
        });
    let primary = compute_object_tree_integrities_for_schema(dir, primary_schema)?;
    if primary.content == expected {
        return Ok(primary);
    }
    let alternate_schema = match primary_schema {
        TreeContentSchema::SequentialV1 => TreeContentSchema::EntryDigestV2,
        TreeContentSchema::EntryDigestV2 => TreeContentSchema::SequentialV1,
    };
    let alternate = compute_object_tree_integrities_for_schema(dir, alternate_schema)?;
    if alternate.content == expected {
        Ok(alternate)
    } else {
        Ok(primary)
    }
}

pub(crate) fn object_tree_snapshot_matches(
    dir: &Path,
    expected_content_integrity: &str,
) -> Result<bool, LpmError> {
    let Some(snapshot) = read_object_tree_snapshot(dir) else {
        return Ok(false);
    };
    if snapshot.metadata_basis != MetadataBasis::Strict
        || snapshot.content_integrity != expected_content_integrity
    {
        return Ok(false);
    }
    let actual_metadata = compute_tree_metadata_integrity(dir)?;
    Ok(actual_metadata == snapshot.metadata_integrity)
}

pub(crate) fn object_tree_snapshot_matches_with_timings(
    dir: &Path,
    expected_content_integrity: &str,
    timings: &mut ReusableObjectCheckTimings,
) -> Result<bool, LpmError> {
    timings.snapshot_read_count = timings.snapshot_read_count.saturating_add(1);
    let snapshot_read_start = std::time::Instant::now();
    let Some(snapshot) = read_object_tree_snapshot(dir) else {
        timings.snapshot_read_ms = timings
            .snapshot_read_ms
            .saturating_add(snapshot_read_start.elapsed().as_millis());
        timings.snapshot_miss_count = timings.snapshot_miss_count.saturating_add(1);
        return Ok(false);
    };
    timings.snapshot_read_ms = timings
        .snapshot_read_ms
        .saturating_add(snapshot_read_start.elapsed().as_millis());
    if snapshot.metadata_basis != MetadataBasis::Strict
        || snapshot.content_integrity != expected_content_integrity
    {
        timings.snapshot_miss_count = timings.snapshot_miss_count.saturating_add(1);
        return Ok(false);
    }
    timings.metadata_hash_count = timings.metadata_hash_count.saturating_add(1);
    let metadata_hash_start = std::time::Instant::now();
    let actual_metadata = compute_tree_metadata_integrity(dir)?;
    timings.metadata_hash_ms = timings
        .metadata_hash_ms
        .saturating_add(metadata_hash_start.elapsed().as_millis());
    if actual_metadata == snapshot.metadata_integrity {
        timings.snapshot_hit_count = timings.snapshot_hit_count.saturating_add(1);
        Ok(true)
    } else {
        timings.snapshot_miss_count = timings.snapshot_miss_count.saturating_add(1);
        Ok(false)
    }
}

pub(crate) fn read_link_tree_snapshot(dir: &Path) -> Option<TreeSnapshot> {
    if let Ok(header) = super::link_meta::LinkMetaHeader::read_from(dir)
        && let Some(snapshot) = header.tree_snapshot
    {
        return Some(snapshot);
    }
    read_tree_snapshot(dir)
}

pub(crate) fn read_tree_snapshot(dir: &Path) -> Option<TreeSnapshot> {
    let path = dir.join(TREE_SNAPSHOT_FILENAME);
    let text = match lpm_common::read_text_file_capped_nofollow(&path, TREE_SNAPSHOT_MAX_BYTES) {
        Ok(text) => text,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return None,
        Err(lpm_common::BoundedReadError::TooLarge { limit, .. }) => {
            tracing::debug!(
                target = %path.display(),
                limit,
                "virtual store: ignoring oversized tree snapshot"
            );
            return None;
        }
        Err(error) => {
            tracing::debug!(
                target = %path.display(),
                "virtual store: ignoring unreadable tree snapshot: {error}"
            );
            return None;
        }
    };
    let snapshot: TreeSnapshot = match serde_json::from_str(&text) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::debug!(
                target = %path.display(),
                "virtual store: ignoring malformed tree snapshot: {error}"
            );
            return None;
        }
    };
    snapshot.is_valid().then_some(snapshot)
}

pub(crate) fn valid_sha256_integrity(value: &str) -> bool {
    let Some(hex_part) = value.strip_prefix("sha256-") else {
        return false;
    };
    hex_part.len() == 64 && hex_part.as_bytes().iter().all(u8::is_ascii_hexdigit)
}

pub(crate) fn write_link_tree_snapshot_best_effort(
    dir: &Path,
    package_dir: &Path,
    integrities: &TreeIntegrities,
    record_guard: bool,
) {
    let shallow_guard = record_guard
        .then(|| read_shallow_package_guard(package_dir))
        .flatten();
    let snapshot = build_tree_snapshot_with_basis(
        integrities.content_schema,
        &integrities.content,
        None,
        &integrities.metadata,
        Some(&integrities.metadata_no_ctime),
        shallow_guard,
        shallow_guard.and_then(|guard| guard.captured_at_nanos),
        MetadataBasis::Strict,
        None,
    );
    if let Err(error) = write_link_snapshot_value(dir, &snapshot) {
        tracing::debug!(
            target = %dir.display(),
            "virtual store: failed to refresh link tree snapshot: {error}"
        );
    }
}

pub(crate) fn refresh_link_snapshot_shallow_guard_best_effort(
    dir: &Path,
    package_dir: &Path,
    snapshot: &TreeSnapshot,
    actual_metadata_integrity: &str,
    actual_metadata_no_ctime: Option<&str>,
) {
    let Some(shallow_guard) = read_shallow_package_guard(package_dir) else {
        return;
    };
    refresh_link_snapshot_shallow_guard_with_guard_best_effort(
        dir,
        snapshot,
        actual_metadata_integrity,
        actual_metadata_no_ctime,
        shallow_guard,
    );
}

pub(crate) fn refresh_link_snapshot_shallow_guard_with_guard_best_effort(
    dir: &Path,
    snapshot: &TreeSnapshot,
    actual_metadata_integrity: &str,
    actual_metadata_no_ctime: Option<&str>,
    shallow_guard: ShallowPackageGuard,
) {
    let needs_backfill =
        snapshot.metadata_integrity_no_ctime.is_none() && actual_metadata_no_ctime.is_some();
    if !shallow_guard.is_non_racy() && !needs_backfill {
        return;
    }
    // A clone-preserved snapshot keeps its whole-second clone digest in the
    // ctime-free slot, which means something else in a strict snapshot.
    let kept_no_ctime = match snapshot.metadata_basis {
        MetadataBasis::Strict => snapshot.metadata_integrity_no_ctime.as_deref(),
        MetadataBasis::ClonePreserved | MetadataBasis::StructuralWindow => None,
    };
    let updated = build_tree_snapshot_with_basis(
        snapshot.content_schema(),
        &snapshot.content_integrity,
        snapshot.layout_content_integrity.as_deref(),
        actual_metadata_integrity,
        actual_metadata_no_ctime.or(kept_no_ctime),
        Some(shallow_guard),
        shallow_guard.captured_at_nanos,
        MetadataBasis::Strict,
        None,
    );
    if let Err(error) = write_link_snapshot_value(dir, &updated) {
        tracing::debug!(
            target = %dir.display(),
            "virtual store: failed to stamp shallow guard on link tree snapshot: {error}"
        );
    }
}

pub(crate) fn write_tree_snapshot(
    dir: &Path,
    integrities: &TreeIntegrities,
) -> Result<(), LpmError> {
    write_tree_snapshot_fields(
        dir,
        integrities.content_schema,
        &integrities.content,
        None,
        &integrities.metadata,
        Some(&integrities.metadata_no_ctime),
        None,
        false,
    )
}

pub(crate) fn write_tree_snapshot_unpublished(
    dir: &Path,
    integrities: &TreeIntegrities,
) -> Result<(), LpmError> {
    write_tree_snapshot_fields(
        dir,
        integrities.content_schema,
        &integrities.content,
        None,
        &integrities.metadata,
        Some(&integrities.metadata_no_ctime),
        None,
        true,
    )
}

/// Build a link entry's [`TreeSnapshot`] in memory (for embedding inside
/// `.lpm-link-meta.json`) without creating a separate file.
pub(crate) fn build_link_tree_snapshot_with_fine_ctime(
    package_dir: &Path,
    integrities: &TreeIntegrities,
    record_guard: bool,
    populated_after_nanos: Option<i128>,
    adopted_direct_rename: bool,
) -> TreeSnapshot {
    let shallow_guard = record_guard
        .then(|| read_shallow_package_guard(package_dir))
        .flatten();
    let effective_after_nanos = match (populated_after_nanos, shallow_guard) {
        (Some(after), Some(guard)) if adopted_direct_rename => {
            guard.package_json_ctime_nanos.map(|jc| jc.min(after))
        }
        (after, _) => after,
    };
    build_tree_snapshot_with_basis(
        integrities.content_schema,
        &integrities.content,
        None,
        &integrities.metadata,
        Some(&integrities.metadata_no_ctime),
        shallow_guard,
        shallow_guard.and_then(|guard| guard.captured_at_nanos),
        MetadataBasis::Strict,
        effective_after_nanos,
    )
}

pub(crate) fn build_tree_snapshot_with_layout_content(
    source_content_integrity: &str,
    layout_integrities: &TreeIntegrities,
) -> TreeSnapshot {
    build_tree_snapshot_with_basis(
        layout_integrities.content_schema,
        source_content_integrity,
        Some(&layout_integrities.content),
        &layout_integrities.metadata,
        Some(&layout_integrities.metadata_no_ctime),
        None,
        None,
        MetadataBasis::Strict,
        None,
    )
}

pub(crate) fn write_tree_snapshot_with_layout_content(
    dir: &Path,
    source_content_integrity: &str,
    layout_integrities: &TreeIntegrities,
) -> Result<(), LpmError> {
    let snapshot =
        build_tree_snapshot_with_layout_content(source_content_integrity, layout_integrities);
    write_link_snapshot_value(dir, &snapshot)
}

#[allow(clippy::too_many_arguments)]
fn write_tree_snapshot_fields(
    dir: &Path,
    content_schema: TreeContentSchema,
    content_integrity: &str,
    layout_content_integrity: Option<&str>,
    metadata_integrity: &str,
    metadata_integrity_no_ctime: Option<&str>,
    shallow_guard: Option<ShallowPackageGuard>,
    unpublished: bool,
) -> Result<(), LpmError> {
    let snapshot = build_tree_snapshot_with_basis(
        content_schema,
        content_integrity,
        layout_content_integrity,
        metadata_integrity,
        metadata_integrity_no_ctime,
        shallow_guard,
        shallow_guard.and_then(|guard| guard.captured_at_nanos),
        MetadataBasis::Strict,
        None,
    );
    write_tree_snapshot_value(dir, &snapshot, unpublished)
}

/// Build the snapshot of a link cloned from an object whose
/// [`ClonePreservedDigests`] are known, in place of walking the clone that
/// started at `cloned_after_nanos`. Returns `None` when the package has no
/// shallow guard or the clock stepped back; walk the clone then.
pub(crate) fn build_clone_preserved_link_snapshot(
    package_dir: &Path,
    content_integrity: &str,
    preserved: &ClonePreservedDigests,
    cloned_after_nanos: i128,
    record_guard: bool,
) -> Option<TreeSnapshot> {
    let shallow_guard = read_shallow_package_guard(package_dir)?;
    // Reuse checks every change time against [cloned_after, captured_at); a
    // clock that stepped back between the two leaves no window to check.
    if shallow_guard
        .captured_at_nanos
        .is_none_or(|captured_at| captured_at <= cloned_after_nanos)
    {
        return None;
    }
    Some(build_tree_snapshot_with_basis(
        TreeContentSchema::SequentialV1,
        content_integrity,
        None,
        &preserved.clone,
        Some(&preserved.restored),
        record_guard.then_some(shallow_guard),
        shallow_guard.captured_at_nanos,
        MetadataBasis::ClonePreserved,
        Some(cloned_after_nanos),
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_tree_snapshot_with_basis(
    content_schema: TreeContentSchema,
    content_integrity: &str,
    layout_content_integrity: Option<&str>,
    metadata_integrity: &str,
    metadata_integrity_no_ctime: Option<&str>,
    shallow_guard: Option<ShallowPackageGuard>,
    captured_at_nanos: Option<i128>,
    metadata_basis: MetadataBasis,
    cloned_after_nanos: Option<i128>,
) -> TreeSnapshot {
    TreeSnapshot {
        schema: content_schema.snapshot_schema(),
        content_integrity: content_integrity.to_owned(),
        layout_content_integrity: layout_content_integrity.map(str::to_owned),
        metadata_integrity: metadata_integrity.to_owned(),
        metadata_integrity_no_ctime: metadata_integrity_no_ctime.map(str::to_owned),
        package_dir_mtime_nanos: shallow_guard.map(|guard| guard.package_dir_mtime_nanos),
        package_dir_ctime_nanos: shallow_guard.and_then(|guard| guard.package_dir_ctime_nanos),
        package_json_size: shallow_guard.map(|guard| guard.package_json_size),
        package_json_mtime_nanos: shallow_guard.map(|guard| guard.package_json_mtime_nanos),
        package_json_ctime_nanos: shallow_guard.and_then(|guard| guard.package_json_ctime_nanos),
        package_dir_entry_count: shallow_guard.and_then(|guard| guard.package_dir_entry_count),
        snapshot_captured_at_nanos: captured_at_nanos,
        clone_preserved: None,
        cloned_after_nanos,
        extracted_after_nanos: None,
        metadata_basis,
    }
}

/// Rewrite the link snapshot at `dir` without its shallow guard, keeping the
/// capture time a clone-preserved snapshot's walk still needs, so no later
/// reuse takes the guard without walking the tree.
pub(crate) fn drop_link_snapshot_guard(
    dir: &Path,
    snapshot: &TreeSnapshot,
) -> Result<(), LpmError> {
    let mut unguarded = snapshot.clone();
    unguarded.package_dir_mtime_nanos = None;
    unguarded.package_dir_ctime_nanos = None;
    unguarded.package_json_size = None;
    unguarded.package_json_mtime_nanos = None;
    unguarded.package_json_ctime_nanos = None;
    unguarded.package_dir_entry_count = None;
    if unguarded.metadata_basis == MetadataBasis::Strict {
        unguarded.cloned_after_nanos = None;
    }
    write_link_snapshot_value(dir, &unguarded)
}

/// Atomically persist `snapshot` for a published link entry by embedding it
/// inside `.lpm-link-meta.json` (and cleaning up any legacy separate
/// `.lpm-tree-snapshot.json` file), falling back to a standalone snapshot file
/// only when `dir` has no `.lpm-link-meta.json` or when embedding would exceed
/// `LINK_META_MAX_BYTES`.
pub(crate) fn write_link_snapshot_value(
    dir: &Path,
    snapshot: &TreeSnapshot,
) -> Result<(), LpmError> {
    if let Some((mut sidecar, _)) =
        super::link_meta::LinkMeta::read_from_with_mtime_if_present(dir)?
    {
        sidecar.schema = super::link_meta::LINK_META_SCHEMA_VERSION;
        sidecar.set_tree_snapshot(Some(snapshot.clone()));
        let embedded = sidecar.write_to_with_snapshot_fallback(dir, false)?;
        if embedded {
            let _ = remove_standalone_tree_snapshot_with_retry(dir)?;
        }
        return Ok(());
    }
    write_tree_snapshot_value(dir, snapshot, false)
}

pub(crate) fn write_tree_snapshot_value(
    dir: &Path,
    snapshot: &TreeSnapshot,
    unpublished: bool,
) -> Result<(), LpmError> {
    let bytes = serde_json::to_vec(snapshot).map_err(|e| {
        LpmError::Store(format!(
            "failed to serialize virtual-store tree snapshot: {e}"
        ))
    })?;
    let final_path = dir.join(TREE_SNAPSHOT_FILENAME);
    if unpublished {
        std::fs::write(&final_path, &bytes).map_err(|error| {
            LpmError::Store(format!(
                "failed to write virtual-store tree snapshot at {}: {error}",
                final_path.display()
            ))
        })
    } else {
        write_file_atomic(&final_path, bytes).map_err(|error| {
            LpmError::Store(format!(
                "failed to atomically install virtual-store tree snapshot at {}: {error}",
                final_path.display()
            ))
        })
    }
}

fn remove_standalone_tree_snapshot_with_retry(dir: &Path) -> Result<bool, LpmError> {
    let path = dir.join(TREE_SNAPSHOT_FILENAME);
    // Windows refuses to delete a file another process, such as a virus
    // scanner, briefly holds open.
    let attempts = if cfg!(windows) { 5 } else { 1 };
    let mut attempt = 0;
    loop {
        attempt += 1;
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) if attempt < attempts => {
                std::thread::sleep(std::time::Duration::from_millis(20 * attempt));
            }
            Err(error) => {
                return Err(LpmError::Store(format!(
                    "failed to remove virtual-store tree snapshot at {}: {error}",
                    path.display()
                )));
            }
        }
    }
}

/// Remove the link snapshot at `dir`, so the next reuse checks the package's
/// content against its object instead of trusting a guard or a metadata
/// digest. Callers do this before writing into the package in place: a write
/// that stops partway can leave the package root, sizes and modification
/// times as they were. Returns whether there was a snapshot to remove.
pub(crate) fn forget_link_tree_snapshot(dir: &Path) -> Result<bool, LpmError> {
    let removed_file = remove_standalone_tree_snapshot_with_retry(dir)?;
    let cleared_embedded = match super::link_meta::LinkMeta::read_from_with_mtime_if_present(dir)? {
        Some((mut sidecar, _)) if sidecar.tree_snapshot.is_some() => {
            sidecar.set_tree_snapshot(None);
            sidecar.write_to(dir)?;
            true
        }
        _ => false,
    };
    Ok(removed_file || cleared_embedded)
}

/// The object's policy identity: its `.lpm-object-integrity`, or, for an
/// object whose tree holds none, its record's.
pub(crate) fn read_object_integrity(dir: &Path) -> Result<String, LpmError> {
    read_object_integrity_with_flags(
        dir,
        true,
        false,
        true,
        None,
        #[cfg(unix)]
        None,
    )
    .map(|(digest, _, _, _, _, _, _, _)| digest)
}

fn validate_optional_in_tree_integrity_sidecar(dir: &Path, expected: &str) -> Result<(), LpmError> {
    let path = dir.join(OBJECT_INTEGRITY_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.file_type().is_file() => {
            let raw = std::fs::read_to_string(&path).map_err(|e| {
                LpmError::Store(format!(
                    "failed to read virtual-store object integrity sidecar at {}: {e}",
                    path.display()
                ))
            })?;
            let digest = raw.trim();
            if digest == expected {
                Ok(())
            } else {
                Err(LpmError::Store(format!(
                    "virtual-store object integrity sidecar mismatch at {}",
                    path.display()
                )))
            }
        }
        _ => Err(LpmError::Store(format!(
            "virtual-store object integrity sidecar is not a regular file at {}",
            path.display()
        ))),
    }
}

fn all_expected_anchors_present(
    object_dir_mtime_nanos: Option<i128>,
    object_dir_ctime_nanos: Option<i128>,
    object_dir_ino: Option<u64>,
    object_dir_nlink: Option<u64>,
    package_json_ino: Option<u64>,
    package_json_mtime_nanos: Option<i128>,
) -> bool {
    // Cold pre-rename publication intentionally omits `object_dir_ctime_nanos`
    // because `rename(2)` bumps directory ctime; the remaining five anchors
    // survive publish rename and still catch restored caches and replacements.
    let _ = object_dir_ctime_nanos;
    #[cfg(unix)]
    {
        object_dir_mtime_nanos.is_some()
            && object_dir_ino.is_some()
            && object_dir_nlink.is_some()
            && package_json_ino.is_some()
            && package_json_mtime_nanos.is_some()
    }
    #[cfg(not(unix))]
    {
        let _ = (object_dir_ino, object_dir_nlink, package_json_ino);
        object_dir_mtime_nanos.is_some() && package_json_mtime_nanos.is_some()
    }
}

fn read_object_integrity_with_flags(
    dir: &Path,
    verify_meta_parent: bool,
    resolve_manifest_name: bool,
    probe_in_tree_sidecar: bool,
    preloaded_record: Option<Option<super::object_record::ObjectRecord>>,
    #[cfg(unix)] meta_dir_fd: Option<std::os::fd::RawFd>,
) -> Result<VerifiedObjectIntegrityFlags, LpmError> {
    let path = dir.join(OBJECT_INTEGRITY_FILENAME);
    let record = match preloaded_record {
        Some(rec) => rec,
        None => {
            #[cfg(unix)]
            {
                match meta_dir_fd {
                    Some(fd) => super::object_record::read_object_record_from_meta_dir_fd(fd, dir),
                    None => read_object_record_with_parent_check(dir, verify_meta_parent),
                }
            }
            #[cfg(not(unix))]
            {
                read_object_record_with_parent_check(dir, verify_meta_parent)
            }
        }
    };
    let can_skip_in_tree_probe = !probe_in_tree_sidecar
        && record.as_ref().is_some_and(|rec| {
            (rec.no_in_tree_markers || rec.clean_package_root)
                && rec.expected_file_count.is_some()
                && rec.expected_total_bytes.is_some()
                && all_expected_anchors_present(
                    rec.object_dir_mtime_nanos,
                    rec.object_dir_ctime_nanos,
                    rec.object_dir_ino,
                    rec.object_dir_nlink,
                    rec.package_json_ino,
                    rec.package_json_mtime_nanos,
                )
        });
    let use_record = if record.is_some() {
        if !can_skip_in_tree_probe {
            matches!(
                std::fs::symlink_metadata(&path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        } else {
            true
        }
    } else {
        false
    };
    if use_record && let Some(record) = record {
        let object_integrity = record.object_integrity.clone();
        let readonly_files = record.readonly_files;
        let clean_package_root = record.clean_package_root;
        let no_optional_peers = record.no_optional_peers;
        let no_lifecycle_scripts = record.no_lifecycle_scripts;
        let completeness = ObjectRecordCompletenessHints {
            expected_file_count: record.expected_file_count,
            expected_total_bytes: record.expected_total_bytes,
            object_dir_mtime_nanos: record.object_dir_mtime_nanos,
            object_dir_ctime_nanos: record.object_dir_ctime_nanos,
            object_dir_ino: record.object_dir_ino,
            object_dir_nlink: record.object_dir_nlink,
            package_json_ino: record.package_json_ino,
            package_json_mtime_nanos: record.package_json_mtime_nanos,
            has_bundled_node_modules: record.has_bundled_node_modules,
            no_in_tree_markers: record.no_in_tree_markers,
            optional_peer_names: record
                .optional_peer_names
                .as_ref()
                .map(|names| std::sync::Arc::<[String]>::from(names.as_slice())),
            has_bin: record.has_bin,
        };
        let (manifest_identity, pending_backfill) = if resolve_manifest_name {
            super::object_record::resolve_store_record_manifest_identity_read_only(dir, record)
        } else {
            (
                super::object_record::WarmManifestIdentity {
                    manifest_name: record.manifest_name,
                    manifest_version: record.manifest_version,
                    verified_for: record.verified_for,
                },
                None,
            )
        };
        return Ok((
            object_integrity,
            readonly_files,
            clean_package_root,
            no_optional_peers,
            no_lifecycle_scripts,
            manifest_identity,
            pending_backfill,
            completeness,
        ));
    }
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() => {}
        _ => {
            return Err(LpmError::Store(format!(
                "virtual-store object integrity sidecar is missing or not a regular file at {}",
                path.display()
            )));
        }
    }
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store object integrity sidecar at {}: {e}",
            path.display()
        ))
    })?;
    let digest = raw.trim();
    let hex_part = digest.strip_prefix("sha256-").ok_or_else(|| {
        LpmError::Store(format!(
            "invalid virtual-store object integrity sidecar at {}: expected sha256-<hex>",
            path.display()
        ))
    })?;
    if hex_part.len() != 64 || !hex_part.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(LpmError::Store(format!(
            "invalid virtual-store object integrity sidecar at {}: expected sha256-<64 hex chars>",
            path.display()
        )));
    }
    let manifest_identity = if resolve_manifest_name {
        let (manifest_name, manifest_version) = super::store::read_manifest_identity_from_dir(dir);
        super::object_record::WarmManifestIdentity {
            manifest_name,
            manifest_version,
            verified_for: Vec::new(),
        }
    } else {
        super::object_record::WarmManifestIdentity::default()
    };
    Ok((
        digest.to_string(),
        false,
        false,
        false,
        false,
        manifest_identity,
        None,
        ObjectRecordCompletenessHints::default(),
    ))
}

pub(crate) fn write_tree_object_integrity(dir: &Path) -> Result<TreeIntegrities, LpmError> {
    let integrities = compute_object_tree_integrities(dir)?;
    write_tree_object_integrity_from_integrities(dir, &integrities)?;
    Ok(integrities)
}

pub(crate) fn write_tree_object_integrity_from_integrities(
    dir: &Path,
    integrities: &TreeIntegrities,
) -> Result<(), LpmError> {
    write_object_integrity_content(dir, &integrities.content)?;
    write_tree_snapshot(dir, integrities)?;
    Ok(())
}

pub(crate) fn write_object_integrity_for_policy(
    dir: &Path,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
) -> Result<TreeIntegrities, LpmError> {
    match policy {
        ObjectIntegrityPolicy::Tree => write_tree_object_integrity(dir),
        ObjectIntegrityPolicy::Source => write_source_object_integrity(dir, source_sri),
    }
}

pub(crate) fn write_object_integrity_for_policy_with_tree(
    dir: &Path,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
    actual: TreeIntegrities,
) -> Result<TreeIntegrities, LpmError> {
    match policy {
        ObjectIntegrityPolicy::Tree => {
            write_tree_object_integrity_from_integrities(dir, &actual)?;
            Ok(actual)
        }
        ObjectIntegrityPolicy::Source => {
            write_source_object_integrity_with_tree(dir, source_sri, &actual)
        }
    }
}

/// Write object integrity + tree snapshot directly inside an unpublished staging
/// directory that will be atomically renamed into `objects/` as a whole.
pub(crate) fn write_object_integrity_for_policy_with_tree_unpublished(
    dir: &Path,
    source_sri: &str,
    policy: ObjectIntegrityPolicy,
    actual: TreeIntegrities,
) -> Result<TreeIntegrities, LpmError> {
    match policy {
        ObjectIntegrityPolicy::Tree => {
            write_object_integrity_content_unpublished(dir, &actual.content)?;
            write_tree_snapshot_unpublished(dir, &actual)?;
            Ok(actual)
        }
        ObjectIntegrityPolicy::Source => {
            let content = source_object_integrity(source_sri);
            write_object_integrity_content_unpublished(dir, &content)?;
            write_tree_snapshot_unpublished(dir, &actual)?;
            Ok(TreeIntegrities {
                content,
                metadata: actual.metadata,
                metadata_no_ctime: actual.metadata_no_ctime,
                stats: actual.stats,
                content_schema: actual.content_schema,
            })
        }
    }
}

pub(crate) fn write_source_object_integrity(
    dir: &Path,
    source_sri: &str,
) -> Result<TreeIntegrities, LpmError> {
    let actual = compute_object_tree_integrities(dir)?;
    write_source_object_integrity_with_tree(dir, source_sri, &actual)
}

pub(crate) fn write_source_object_integrity_with_tree(
    dir: &Path,
    source_sri: &str,
    actual: &TreeIntegrities,
) -> Result<TreeIntegrities, LpmError> {
    let content = source_object_integrity(source_sri);
    write_object_integrity_content(dir, &content)?;
    write_tree_snapshot(dir, actual)?;
    Ok(TreeIntegrities {
        content,
        metadata: actual.metadata.clone(),
        metadata_no_ctime: actual.metadata_no_ctime.clone(),
        stats: actual.stats,
        content_schema: actual.content_schema,
    })
}

pub(crate) fn write_object_integrity_content(dir: &Path, content: &str) -> Result<(), LpmError> {
    let path = dir.join(OBJECT_INTEGRITY_FILENAME);
    write_file_atomic(&path, format!("{content}\n")).map_err(|e| {
        LpmError::Store(format!(
            "failed to write virtual-store object integrity sidecar: {e}"
        ))
    })
}

fn write_object_integrity_content_unpublished(dir: &Path, content: &str) -> Result<(), LpmError> {
    let path = dir.join(OBJECT_INTEGRITY_FILENAME);
    let mut bytes = Vec::with_capacity(content.len() + 1);
    bytes.extend_from_slice(content.as_bytes());
    bytes.push(b'\n');
    std::fs::write(&path, bytes).map_err(|e| {
        LpmError::Store(format!(
            "failed to write virtual-store object integrity sidecar: {e}"
        ))
    })
}

pub fn source_object_integrity(source_sri: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-v2-source-object-integrity\0");
    hasher.update(source_sri.as_bytes());
    format!("sha256-{}", hex::encode(hasher.finalize()))
}
