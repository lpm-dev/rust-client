//! Shared v2 primitives retained under the `v2` module path for API
//! compatibility. The experimental v3 store reuses the graph-key, link,
//! build-cache, and integrity machinery here while adding file-level CAS.
//! Unset `LPM_STORE_VERSION`, `v2`, or `2` selects this layout.
//!
//! # Layout
//!
//! ```text
//! $HOME/.lpm/store/v2/
//! ├── objects/<sri>/                 # Content-addressable extracted bytes
//! └── links/<graph-key>/
//!     ├── node_modules/
//!     │   ├── <pkg>/                 # Independent clone/reflink/copy from objects/<sri>
//!     │   └── <dep_local>/           # Symlink → ../../<other-graph-key>/node_modules/<dep>
//!     └── .lpm-link-meta.json        # Sidecar (see [`link_meta`])
//! ```
//!
//! # Identity model
//!
//! Two installations of the same `(name, version)` are interchangeable
//! iff their [`GraphKey`] inputs match. The key folds in:
//!
//! - canonical name + exact version
//! - platform tuple `(os, cpu, libc)` — libc is `Some` only on Linux
//!   (sharp / esbuild ship per-libc binaries, so collapsing it would
//!   produce incorrect cross-distro reuse)
//! - peer-context (empty in hoisted mode; sorted `name@version` list
//!   in isolated mode)
//! - dep edges `(local_name → target_name@version)` — preserves the
//!   isolated linker's [`LinkTarget::dependencies`] identity contract
//! - npm-alias edges `(local_name → canonical_target_name)` —
//!   preserves [`LinkTarget::aliases`]
//! - root-link names — preserves [`LinkTarget::root_link_names`]
//!
//! [`LinkTarget::dependencies`]: ../../../lpm-linker/src/lib.rs
//! [`LinkTarget::aliases`]: ../../../lpm-linker/src/lib.rs
//! [`LinkTarget::root_link_names`]: ../../../lpm-linker/src/lib.rs
//!
//! See [`GraphKey::derive`] for the exact byte layout fed into BLAKE3.

pub mod build_cache;
pub(crate) mod finalize_permits;
pub(crate) mod fs_util;
mod global_rel;
pub mod graph_key;
pub(crate) mod integrity;
pub mod link_meta;
#[cfg(unix)]
pub(crate) mod link_preclone;
pub(crate) mod local_source;
pub(crate) mod object_meta_index;
pub(crate) mod object_record;
pub mod platform;
pub mod store;
pub(crate) mod tree_hash;
pub(crate) mod warm_index;

pub use build_cache::{
    BUILD_ARTIFACT_COMPLETE_FILENAME, BuildArtifact, BuildArtifactManifest, BuildArtifactPublish,
    BuildCacheKey, BuildKeyInputs, BuildPlatformFingerprint, BuildRuntimeFingerprint,
    BuildSandboxFingerprint, BuildScriptFingerprint,
};
#[cfg(target_os = "linux")]
pub use fs_util::linux_copy::{
    copy_file as linux_copy_file, copy_file_at_writable_io as linux_copy_file_at_writable_io,
    copy_file_at_writable_io_with_reflink as linux_copy_file_at_writable_io_with_reflink,
    copy_file_plain_io as linux_copy_file_io, copy_file_warm_plain_io as linux_copy_file_warm_io,
    dir_supports_reflink as linux_dir_supports_reflink,
};
#[cfg(windows)]
pub use fs_util::windows_copy::{
    copy_file_plain_io_with_refs as windows_copy_file_io_with_refs,
    pair_refs_support as windows_pair_refs_support,
    pair_supports_refs as windows_pair_supports_refs,
};
pub use fs_util::{
    ensure_tree_regular_files_owner_writable, is_staging_dir_name,
    package_dir_may_run_install_scripts, staging_sibling,
};
pub use global_rel::{
    GLOBAL_VIRTUAL_STORE_REL_PREFIX, global_virtual_store_rel_tag,
    parse_global_virtual_store_rel_tag,
};
pub use graph_key::{DepEdge, GraphKey, GraphKeyInputs, LinkerModeTag, PeerEntry};
pub use integrity::source_object_integrity;
pub use link_meta::{
    LINK_META_FILENAME, LINK_META_SCHEMA_VERSION, LinkMeta, LinkMetaDep, LinkMetaPlatform,
    PROJECT_STORE_INDEX_FILENAME, PROJECT_STORE_INDEX_LOCK_FILENAME,
    PROJECT_STORE_INDEX_SCHEMA_VERSION, PendingStoreIndex, ProjectStoreIndex,
};
pub use local_source::local_source_fingerprint;
pub use object_record::{RecordFileIdentity, WarmLinkMetaHints, WarmManifestIdentity};
pub use platform::PlatformTuple;
pub use store::{
    COMPAT_ISLAND_COMPLETE_FILENAME, CompatIslandKeyEntry, DepLink, ENV_TRUST_RESTORED_STORE,
    ENV_V2_OBJECT_INTEGRITY, ExtractedObject, FreshObjectIntegrity, FusedExtractResult,
    FusedLinkSpec, LinkEntry, LinkEntryFiles, LinkEntryRequest, LinkEntryTimings,
    LinkPrecloneSessionGuard, LinkedDirectoryEntryRequest, LocalSourcePopulation,
    ObjectIntegrityPolicy, ObjectLinkHints, ReusableObject, ReusableObjectCheckTimings,
    ReusableObjectValidationBatch, Store, StoreV2Paths, V2ObjectVerifyOutcome,
    VerifiedObjectIntegrity, VolumePopulatePermit, clone_guards_distrusted, compat_island_key,
    declared_nested_self_dep_symlink, distrust_clone_guards, read_manifest_identity_from_dir,
    read_manifest_name_from_dir, trust_restored_store_enabled, trust_restored_store_from_env,
    valid_nested_self_dep_symlink,
};
#[cfg(any(debug_assertions, test))]
pub use store::{TrustRestoredStoreOverrideGuard, override_trust_restored_store_for_test};
