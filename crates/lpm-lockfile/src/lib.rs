//! Lockfile read/write for LPM: `lpm.lock`, a human-readable TOML file.
//!
//! Design principles (from research doc Section 8):
//! - Sorted entries for deterministic diffs
//! - One entry per package for minimal merge conflicts
//! - Includes integrity hashes for verification
//! - Schema-versioned (`lockfile-version`), not tool-versioned

mod conflict;
mod error;
mod fixed_point;
mod importer_set;
mod io;
mod libc_verification;
mod model;
mod parse_cache;
pub mod source;
mod toml_reader;
mod toml_writer;

pub use conflict::{
    ConflictedLockfileRepair, SplitConflictedLockfile, file_has_git_conflict_markers,
    has_git_conflict_markers, is_fatal_conflict_repair_error, read_conflicted_lockfile_text,
    repair_clean_merged_lockfile, repair_conflicted_lockfile,
    repair_conflicted_lockfile_with_selector, split_git_conflict_sides,
};
pub use error::LockfileError;
pub use fixed_point::{verify_frozen_fixed_point, verify_frozen_fixed_point_for_layout};
pub use importer_set::{
    ImporterScope, ImporterSet, MergedImporterLockfile, MergedMemberProjection, MergedRoot,
    MergedRootScope, disambiguate_member_instance_id, normalize_source_for_importer,
};
pub use io::{
    ProjectLockfile, ProjectLockfileView, lockfile_version_from_header,
    read_lockfile_version_from_header, remove_obsolete_binary_lockfile,
};
pub use libc_verification::{
    LibcVerification, LibcVerificationCandidate, forget_libc_verification_attempts,
    libc_verification_generation, record_libc_verification_attempts, record_libc_verifications,
};
pub use model::{
    CatalogSnapshotEntry, CatalogSnapshots, DEFAULT_RESOLVED_WITH, ImporterSnapshot,
    ImporterSnapshots, LOCKFILE_NAME, LOCKFILE_VERSION,
    LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES,
    LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES, LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES,
    LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS, LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS,
    LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES, LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES,
    LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES, LOCKFILE_VERSION_WITH_PROVENANCE,
    LOCKFILE_VERSION_WITH_RANGE_PATCHES, LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS,
    LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS, LOCKFILE_VERSION_WITH_STRUCTURED_PEERS,
    LOCKFILE_VERSION_WITH_VERIFIED_LIBC, LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS,
    LockedPackage, LockedProvenance, LockedRegistrySignature, LockedRootResolution, Lockfile,
    LockfileMetadata, LockfilePatch, LockfilePatchApplied, LockfilePatches, LockfileRuntime,
    LockfileRuntimes, PackageKey, RootResolutions, ValidatedLockfile, is_recordable_tarball_hint,
    is_safe_source, is_valid_package_name,
};
pub use parse_cache::{ParseCacheStats, parse_cache_stats};
pub use source::{Source, SourceParseError, safe_source_identity};

/// The binary lockfile earlier LPM CLI versions wrote beside `lpm.lock`.
/// Nothing reads it. Lockfile writes remove it, and commands that publish,
/// copy or snapshot a project leave it out.
pub const OBSOLETE_BINARY_LOCKFILE_NAME: &str = "lpm.lockb";

/// Maximum accepted size of the authoritative human-readable lockfile.
pub const TOML_LOCKFILE_SIZE_CAP_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(test)]
mod tests;
