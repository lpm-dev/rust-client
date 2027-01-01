//! Virtual-store-aware linker.
//!
//! Sits next to the rollback-only v1 [`crate::link_packages`] /
//! [`crate::link_packages_hoisted`] paths and is selected by default.
//! Explicit `LPM_STORE_VERSION=v1` keeps the v1 linker paired with the
//! v1 store writer for rollback. Instead of materializing per-project
//! wrappers under `<project>/.lpm/wrappers/<segment>/node_modules/<pkg>/`,
//! the v2 linker:
//!
//! 1. Wipes any v1-style project link state
//!    (`<project>/.lpm/wrappers/`, `<project>/.lpm/hoisted/`).
//! 2. Derives a [`GraphKey`] for every [`LinkTarget`] in the install
//!    set so cross-references between targets resolve to stable
//!    graph-key directory names.
//! 3. Calls [`Store::populate_link_entry`] per target, which materializes
//!    independent package bytes from `objects/<sri>/` into
//!    `links/<graph-key>/node_modules/<name>/` and writes sibling
//!    dep + peer symlinks alongside.
//! 4. Writes project-side `node_modules/<root_link_name>` symlinks
//!    pointing into the materialized link entries.
//! 5. Generates `.bin/` shims by walking the project-side symlinks —
//!    same shape as v1's, but resolving through v2 paths.
//!
//! # Peer-context
//!
//! Each [`LinkTarget`] carries structured peer edges
//! threaded through from the resolver
//! (`ResolvedPackage.peers` → `InstallPackage.peers` →
//! `LinkTarget.peers`). The linker uses these to:
//!
//! - Synthesize peer-edge sibling symlinks INSIDE each link entry
//!   (a peer is `<links/A-key>/node_modules/<peer>` → symlink to
//!   `<links/peer-key>/node_modules/<peer>/`). Without this,
//!   Node's symlink-walk-up from inside the link entry never
//!   reaches the peer.
//! - Fold the peer-context into [`GraphKey`] via
//!   `GraphKeyInputs::with_peer_edges`, so two projects sharing the same
//!   edge graph but different peer pinning produce distinct keys.
//!   Without this, cross-project sharing of `links/<key>/` would be
//!   incorrect for any package whose peer resolution depends on
//!   the consuming project's other packages.
//!
//! Current-schema lockfiles persist `LinkTarget.peers`, including
//! meaningful empty sets for packages without resolved peers. Older
//! callers that arrive with unknown peer context can still fall back
//! to deriving it from the just-extracted `package.json` in
//! `objects/<sri>/` and intersecting with the install-set's `(name,
//! version)` map. That fallback requires the object directory to
//! exist before plan preparation.
//!
//! # Multi-source disambiguation
//!
//! The internal key map keys by `(name, version, wrapper_id)`, not
//! `(name, version)`. Two `LinkTarget`s with the same `(name,
//! version)` but different sources (e.g., one `Source::Registry` +
//! one `Source::Tarball` distinguished by `wrapper_id`) get
//! distinct GraphKeys via `with_root_link_names` + the dep-edge
//! disambiguation that flows from each target's own `wrapper_id`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_store::v2::{
    DepLink, ExtractedObject, GraphKey, LinkEntryRequest, LinkMetaPlatform,
    LinkedDirectoryEntryRequest, LinkerModeTag, PlatformTuple, Store, VerifiedObjectIntegrity,
};

use crate::validation::is_safe_node_modules_entry_name as is_safe_root_link_name;
use crate::{
    LinkDependency, LinkResult, LinkTarget, LinkerMode, Materialization, MaterializedPackage,
    VirtualStoreMode,
};

mod bin_shims;
pub use bin_shims::{
    LifecycleBin, LifecycleBinProvider, MissingBinTarget, WorkspaceMemberBinPlan,
    WorkspaceMemberBinSource, bin_shim_points_into_any_dir, create_lifecycle_bin_links,
    link_workspace_member_bins, link_workspace_member_bins_with, reconcile_rebuilt_package_bins,
    relink_workspace_member_bins_from_record, workspace_member_bin_shims_intact,
    workspace_member_bins_ready, workspace_member_bins_recorded,
};
mod compat_island;
pub mod flat_hoist;
mod keymap;
pub mod project_store;
mod reconcile;

use self::bin_shims::create_bin_links_v2;
use self::compat_island::CompatibilityLinks;
pub use self::compat_island::project_compatibility_bins_ready;
pub use self::flat_hoist::{
    HOISTED_MANIFEST_MAX_BYTES, HOISTED_V2_ID_FILENAME, HOISTED_V2_MANIFEST_FILENAME,
    HOISTED_V2_NM_ID_FILENAME, HoistedV2Entry, HoistedV2Manifest, hoisted_v2_id_path,
    hoisted_v2_manifest_path, hoisted_v2_nm_id_path, is_flat_hoist_layout_impossibility,
    link_packages_flat_hoisted, read_hoisted_v2_generation_id, refresh_flat_hoisted_bins,
    remove_hoisted_v2_state, workspace_members_reference_shared_store,
};
use self::keymap::derive_graph_keys;
pub use self::keymap::{GraphKeyCache, KeyMap};
pub use self::project_store::{
    DeferredSharedStorePrune, GLOBAL_VIRTUAL_STORE_REL_PREFIX, PROJECT_HIDDEN_NODE_MODULES,
    PROJECT_MANIFEST_FILENAME, PROJECT_STORE_ID_FILENAME, PROJECT_VIRTUAL_STORE_DIR,
    ProjectOwnershipManifest, SharedFallbackEntryMeta, SharedWorkspaceScan,
    detect_foreign_package_manager, ensure_virtual_store_id, finalize_deferred_isolated_store,
    finalize_shared_workspace_store_prune, global_members_share_root_fallback,
    global_virtual_store_rel_tag, is_lpm_managed_symlink, link_dir_in, link_package_dir_in,
    parse_global_virtual_store_rel_tag, project_hidden_node_modules_dir, project_link_dir,
    project_link_package_dir, project_manifest_path, project_virtual_store_root,
    prune_orphaned_local_store_entries, prune_removed_packages_from_project_store,
    prune_shared_workspace_virtual_store, prune_shared_workspace_virtual_store_with_scan,
    read_virtual_store_id, reconcile_global_hidden_fallback_from_manifest,
    reconcile_global_workspace_hidden_fallback, reconcile_shared_workspace_hidden_fallback,
    reconcile_shared_workspace_hidden_fallback_with_cache,
    reconcile_shared_workspace_hidden_fallback_with_scan, reconcile_shared_workspace_virtual_store,
    resolve_installed_virtual_store_root, resolve_virtual_store_root,
    restore_pristine_project_package_dir, scan_shared_workspace_ownership,
    sync_workspace_root_modules_yaml, update_project_store_after_uninstall,
};
#[cfg(all(test, unix))]
use self::reconcile::symlink_points_to;
use self::reconcile::{
    cleanup_v1_state, create_root_symlinks, ensure_node_modules_dir_with_status, ensure_real_dir,
};

/// Cached immutable object flags forwarded from [`lpm_store::v2::ReusableObject`]
/// so project-local linking avoids a second `<sri>.json` read on warm hits and
/// hidden-fallback reconciliation can skip `package.json` scans for packages
/// without `peerDependenciesMeta`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmObjectHints {
    pub readonly_files: bool,
    pub clean_package_root: bool,
    pub no_optional_peers: bool,
    pub no_lifecycle_scripts: bool,
    /// Prevalidated object directory path (from `ReusableObject::path`),
    /// allowing `resolve_package_source_dir` to skip redundant SRI decoding,
    /// `global_object_move_lock` acquisition, and directory probes on warm hits.
    pub source_dir: Option<PathBuf>,
    /// Present ONLY when this object was freshly published into canonical
    /// `objects/<sri>` by the current process (e.g. workspace replay prefetch).
    /// Linkers MUST re-verify `identity.matches_object_dir(&source_dir)` at
    /// link time before trusting cached flags or skipping per-file immutability
    /// probes (`DECISIONS.md` #10).
    pub published_record_identity: Option<lpm_store::v2::RecordFileIdentity>,
    /// Expected regular package file count recorded at extraction time.
    pub expected_file_count: Option<u64>,
    /// Expected total unpacked byte length recorded at extraction time.
    pub expected_total_bytes: Option<u64>,
}

/// One LinkTarget plus the source SRI needed to resolve its v2 object
/// directory. The install pipeline carries the SRI via
/// [`crate::v2::TargetSource::sri`]; v2 looks it up to compute
/// `<HOME>/.lpm/store/v2/objects/<sri>/`.
#[derive(Debug, Clone)]
pub struct V2Target {
    /// Exact identity of this resolved package instance.
    pub instance_id: lpm_common::PackageInstanceId,
    /// Same identity surface as v1.
    pub target: Arc<LinkTarget>,
    /// Exact dependency provider for each manifest-local dependency slot.
    pub dependency_targets: HashMap<String, lpm_common::PackageInstanceId>,
    /// Exact peer provider for each manifest-local peer slot.
    pub peer_targets: HashMap<String, lpm_common::PackageInstanceId>,
    /// SRI of the source tarball. Required to locate the object dir
    /// at `<HOME>/.lpm/store/v2/objects/<sri>/`.
    pub source_sri: String,
    /// Optional runtime ABI scope for scriptable/native packages when a
    /// workspace's members declare heterogeneous Node.js selectors. `None`
    /// on single projects, uniform workspaces, and pure-JS packages.
    pub runtime_abi: Option<Arc<str>>,
    /// The project that owns this package's link entry if the package has
    /// install scripts, for a project that links into the global store.
    pub script_scope: Option<Arc<str>>,
    /// The project that owns the package's link entry, when the project's
    /// tools write into it. `None` for a package whose entry every project
    /// with the same graph links to.
    pub project_scope: Option<Arc<str>>,
    /// True when `project_scope` exists solely because the package writes into
    /// a sibling directory (e.g. `@prisma/client` -> `../.prisma/client/`),
    /// NOT because it is patched by `patch-package`, matched by `REWRITERS`, or
    /// explicitly listed in `lpm.unsharedPackages`.
    pub project_scope_writes_beside_only: bool,
    /// Verified object digest available on warm cache hits.
    pub verified_object_integrity: Option<VerifiedObjectIntegrity>,
    /// Object produced by the extraction path for immediate link-populate.
    /// Warm cache paths cannot construct this value, so they leave it empty
    /// and use populate-time object validation.
    pub fresh_object: Option<ExtractedObject>,
    /// Object record hints captured during warm validation so `populate_project_link_entry`
    /// does not re-open `<sri>.json`.
    pub warm_object_hints: Option<WarmObjectHints>,
}

impl V2Target {
    #[inline]
    pub(super) fn known_no_lifecycle_scripts(&self) -> bool {
        self.warm_object_hints
            .as_ref()
            .is_some_and(|h| h.no_lifecycle_scripts)
            || self
                .fresh_object
                .as_ref()
                .is_some_and(|obj| obj.no_lifecycle_scripts())
    }
}

/// Pre-computed plan handed across the three-phase v2 link API
/// ([`link_v2_prepare`] → [`link_v2_one`] → [`link_v2_finalize`]).
///
/// **Why three phases.** A single-entry linker would have to wait for
/// the entire fetch barrier before starting any link work. With the
/// plan precomputed once, per-package [`link_v2_one`] tasks can spawn
/// as each object materializes — overlapping link wall-time with the
/// fetch loop instead of accumulating it on the critical path.
///
/// [`link_packages_v2`] drives all three phases internally and stays
/// as the contract for callers (tests, non-event-driven install paths)
/// that don't want to thread per-pkg dispatch.
pub struct LinkPlanV2 {
    /// Owning project directory whose `node_modules/` gets root symlinks, `.bin/`,
    /// and `.lpm/.manifest.json`.
    pub project_dir: PathBuf,
    /// Owning virtual store root (`<project>/node_modules/.lpm` for standalone
    /// projects, `<workspace_root>/node_modules/.lpm` for owned workspace members,
    /// or `<LPM_HOME>/store/v2/links` when `virtual_store_mode == Global`).
    pub virtual_store_root: PathBuf,
    /// Virtual store placement (`Local` = `node_modules/.lpm/`, `Global` =
    /// `<LPM_HOME>/store/v2/links/`).
    pub virtual_store_mode: VirtualStoreMode,
    /// In global mode, the workspace root's `node_modules/.lpm` when this
    /// importer shares the hidden fallback there, as importers do in local mode.
    pub workspace_fallback_root: Option<PathBuf>,
    /// True when `virtual_store_root` is shared across workspace members.
    pub is_shared_workspace_store: bool,
    /// Targets after [`ensure_peer_context`] resolved any missing
    /// peer-context (lockfile fast-path fallback). The same slice
    /// downstream phases iterate.
    pub augmented_targets: Vec<Arc<V2Target>>,
    /// `(name, version, wrapper_id) → GraphKey` lookup table populated
    /// by [`derive_graph_keys`]. Read-only for the per-package and
    /// finalize phases.
    pub key_map: KeyMap,
    /// Host platform tuple stamped into every sidecar.
    pub platform: PlatformTuple,
    /// Pre-built `Arc<LinkMetaPlatform>` shared by every [`link_v2_one`]
    /// call. Built once in [`link_v2_prepare`]; cloning is a single atomic
    /// refcount bump instead of 3 string allocations per package.
    pub meta_platform: Arc<LinkMetaPlatform>,
    /// Linker-mode tag — propagates into [`LinkerModeTag`] for
    /// per-target graph-key derivation in case any caller wants to
    /// re-derive a key after prepare (none today, but the plan is
    /// authoritative).
    pub linker_mode: LinkerMode,
    /// When `true`, disables the hidden private fallback directory
    /// `<project>/node_modules/.lpm/node_modules/`.
    pub strict_hoist: bool,
    /// Serializes and caches `ensure_virtual_store_ready` and once-per-plan
    /// filesystem capability probes so concurrent `link_v2_one` tasks never
    /// race while creating `.lpm/` or `.store-id` and avoid repeating per-package
    /// `stat`/`geteuid`/`getenv`/reflink probes.
    virtual_store_ready: std::sync::Mutex<Option<project_store::VirtualStoreReadyState>>,
    virtual_store_ready_fast: std::sync::OnceLock<project_store::VirtualStoreReadyState>,
    /// Graph key directory names appearing more than once across
    /// `augmented_targets`. Direct-into-final-dir staging is disabled for any
    /// key in this set so duplicate instances never race on `final_dir`.
    duplicate_graph_keys: HashSet<String>,
    /// Top-level `node_modules/<slot>` names reserved for direct workspace
    /// member links so flat hoisting nests conflicting transitive packages
    /// instead of placing them at root where workspace linking overwrites them.
    pub reserved_root_slots: HashSet<String>,
    /// Whether already-materialized entries inside `virtual_store_root` may be
    /// reused without restaging from `~/.lpm/store/v2/objects/<sri>/`.
    pub trust_existing_local_store: bool,
    /// When `true` (active recursive workspace transaction), defer destructive
    /// pruning of isolated stores until after the workspace transaction commits.
    pub defer_store_pruning: bool,
    /// When `true`, unapproved lifecycle-script packages may still hardlink
    /// read-only CAS files on Linux non-CoW and Windows local NTFS filesystems
    /// because lifecycle execution always calls `detach_package_hardlinks`
    /// before running scripts.
    pub defer_script_detach: bool,
    /// Active package import method controlling hardlink / CoW clone / copy
    /// materialization from the global store into `node_modules/`.
    pub package_import_method: lpm_common::PackageImportMethod,
    /// True when the active import method tightened relative to the previous
    /// recorded install (e.g. `auto`/`hardlink` -> `clone`/`copy` or `clone` -> `copy`).
    pub import_method_tightened: bool,
    /// When `true` (shared recursive workspace install where neither dependency
    /// auto-build nor member lifecycle scripts will run before commit), skip
    /// the per-member additive hidden-fallback pass and let the single
    /// pre-commit `reconcile_shared_workspace_hidden_fallback` pass write it.
    pub defer_hidden_fallback: bool,
    /// When `true`, the caller single-flights every `(virtual_store_root, graph_key)`
    /// across workspace members so fresh shared virtual stores can safely stage
    /// directly into `final_dir` without `.tmp-stage-*` + `rename`.
    pub single_flight_shared_store: bool,
    /// When `true`, the shared workspace virtual store was freshly created for
    /// this install run (even if a sibling member created the directory first).
    pub shared_store_created_fresh: bool,
    /// Pending `LinkMeta` entries collected by `populate_project_link_entry`
    /// and flushed atomically into `<virtual_store_root>/.store-index` once at
    /// finalize (or once at workspace pre-commit reconcile when shared).
    pending_store_index: Arc<lpm_store::v2::PendingStoreIndex>,
    /// `true` when `pending_store_index` is owned by an outer workspace
    /// coordinator (set via [`Self::with_shared_store_index`]), which is
    /// responsible for flushing it on workspace completion/failure. Standalone
    /// plans targeting a shared store still own their own pending batch and
    /// therefore flush it on `Drop`.
    has_external_store_index: bool,
    /// GraphKey directory names whose freshly linked, unpatched CAS targets
    /// carried `no_optional_peers = true` during `link_v2_one`, so
    /// `link_v2_finalize` can skip re-opening `package.json` even though
    /// `fetch.rs` attaches `warm_object_hints` to per-task `V2Target` clones.
    observed_no_optional_peers: std::sync::Mutex<HashSet<String>>,
    observed_optional_peer_names: std::sync::Mutex<HashMap<String, Vec<String>>>,
    observed_no_bin: std::sync::Mutex<HashSet<String>>,
}

impl LinkPlanV2 {
    /// Configure whether the hidden private fallback directory
    /// (`node_modules/.lpm/node_modules/`) is disabled.
    pub fn with_strict_hoist(mut self, strict_hoist: bool) -> Self {
        self.strict_hoist = strict_hoist;
        self
    }

    /// Configure whether link entries are materialized in the project-local
    /// `node_modules/.lpm/` store (`Local`, default) or the machine-global
    /// `<LPM_HOME>/store/v2/links/` store (`Global`). Ignored in `Hoisted` mode.
    pub fn with_virtual_store_mode(mut self, mode: VirtualStoreMode, store: &Store) -> Self {
        if self.linker_mode == LinkerMode::Hoisted || mode == VirtualStoreMode::Local {
            self.virtual_store_mode = VirtualStoreMode::Local;
            return self;
        }
        self.virtual_store_mode = VirtualStoreMode::Global;
        self.virtual_store_root = store.paths().links_root();
        self.is_shared_workspace_store = false;
        self.has_external_store_index = false;
        *self
            .virtual_store_ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.virtual_store_ready_fast = std::sync::OnceLock::new();
        self
    }

    /// Offer a global-mode importer's packages through the hidden fallback in
    /// `root_store`, the workspace root's `node_modules/.lpm`.
    pub fn with_workspace_fallback(mut self, root_store: Option<PathBuf>) -> Self {
        self.workspace_fallback_root = root_store;
        self
    }

    /// Isolate this target to its own `<project>/node_modules/.lpm/` rather
    /// than sharing `<workspace_root>/node_modules/.lpm/` (used when a member's
    /// effective `strict_hoist` disagrees with the workspace root's policy).
    pub fn with_isolated_virtual_store(mut self) -> Result<Self, LpmError> {
        if self.virtual_store_mode == VirtualStoreMode::Global {
            return Ok(self);
        }
        if self.is_shared_workspace_store {
            self.virtual_store_root = project_store::project_virtual_store_root(&self.project_dir);
            self.is_shared_workspace_store = false;
            *self
                .virtual_store_ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            self.virtual_store_ready_fast = std::sync::OnceLock::new();
        }
        Ok(self)
    }

    /// Share a coordinator-owned pending `.store-index` batch across workspace
    /// members targeting the same shared virtual store root so the entire
    /// monorepo flushes `<workspace>/node_modules/.lpm/.store-index` once.
    pub fn with_shared_store_index(
        mut self,
        pending: Arc<lpm_store::v2::PendingStoreIndex>,
    ) -> Self {
        if self.virtual_store_mode == VirtualStoreMode::Global {
            return self;
        }
        self.pending_store_index = pending;
        self.has_external_store_index = true;
        self
    }

    /// Reserve top-level `node_modules/<slot>` names (such as direct workspace
    /// member links) so flat hoisting nests conflicting transitive packages
    /// instead of placing them at root.
    pub fn with_reserved_root_slots(mut self, slots: HashSet<String>) -> Self {
        self.reserved_root_slots = slots;
        self
    }

    fn ensure_store_ready(
        &self,
        store: &Store,
    ) -> Result<project_store::VirtualStoreReadyState, LpmError> {
        if let Some(state) = self.virtual_store_ready_fast.get() {
            return Ok(state.clone());
        }
        let mut ready = self
            .virtual_store_ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg_attr(not(windows), allow(unused_mut))]
        if let Some(state) = ready.as_mut() {
            #[cfg(windows)]
            if self.package_import_method.allows_reflink() && state.windows_refs_support.is_none() {
                let objects_root = store.paths().objects_root();
                if objects_root.exists() {
                    state.windows_refs_support = Some(lpm_store::v2::windows_pair_refs_support(
                        &objects_root,
                        &self.virtual_store_root,
                    ));
                }
            }
            #[cfg(windows)]
            let cache_fast = !self.package_import_method.allows_reflink()
                || state.windows_refs_support.is_some();
            #[cfg(not(windows))]
            let cache_fast = true;
            if cache_fast {
                let _ = self.virtual_store_ready_fast.set(state.clone());
            }
            return Ok(state.clone());
        }
        let created_fresh = project_store::ensure_virtual_store_ready(
            &self.project_dir,
            &self.virtual_store_root,
            !self.is_shared_workspace_store,
        )?;
        let state = project_store::VirtualStoreReadyState::probe(
            &self.virtual_store_root,
            store,
            created_fresh,
            self.package_import_method,
            self.import_method_tightened,
        );
        #[cfg(windows)]
        let cache_fast =
            !self.package_import_method.allows_reflink() || state.windows_refs_support.is_some();
        #[cfg(not(windows))]
        let cache_fast = true;
        if cache_fast {
            let _ = self.virtual_store_ready_fast.set(state.clone());
        }
        *ready = Some(state.clone());
        Ok(state)
    }

    /// Flush any pending `.store-index` entries accumulated by this plan into
    /// `<virtual_store_root>/.store-index`. Safe to call on error/abort paths
    /// so entries already published on disk remain indexed for warm reuse.
    pub fn flush_pending_store_index(&self) -> Result<(), LpmError> {
        if self.virtual_store_mode == VirtualStoreMode::Global {
            return Ok(());
        }
        self.pending_store_index.flush_to(&self.virtual_store_root)
    }

    /// Allow direct-into-final-dir staging on a freshly created shared workspace
    /// virtual store when the caller single-flights every `(virtual_store_root, graph_key)`.
    pub fn with_shared_store_direct_stage(
        mut self,
        single_flight: bool,
        created_fresh: bool,
    ) -> Self {
        self.single_flight_shared_store = single_flight;
        self.shared_store_created_fresh = created_fresh;
        self
    }

    fn key_is_unique_in_plan(&self, key_dir_name: &str) -> bool {
        !self.duplicate_graph_keys.contains(key_dir_name)
    }

    /// Control whether pre-existing project-local virtual store entries may be
    /// reused without restaging from the immutable global store.
    pub fn with_trust_existing_local_store(mut self, trust: bool) -> Self {
        self.trust_existing_local_store = trust;
        self
    }

    /// Defer destructive pruning of isolated project-local virtual stores
    /// until the caller commits its workspace transaction.
    pub fn with_deferred_store_pruning(mut self, defer: bool) -> Self {
        self.defer_store_pruning = defer;
        self
    }

    /// Allow hardlinking unapproved lifecycle-script packages on non-CoW Linux
    /// and Windows NTFS filesystems when no lifecycle scripts will run eagerly
    /// during this install.
    pub fn with_defer_script_detach(mut self, defer: bool) -> Self {
        self.defer_script_detach = defer;
        self
    }

    /// Configure the typed package import method for this link plan.
    pub fn with_package_import_method(mut self, method: lpm_common::PackageImportMethod) -> Self {
        self.package_import_method = method;
        self
    }

    /// Record whether the active import method tightened compared to the
    /// previous install so existing entries are detached or restaged.
    pub fn with_import_method_tightened(mut self, tightened: bool) -> Self {
        self.import_method_tightened = tightened;
        self
    }

    /// Whether reusing an existing project-local entry for `target` under this
    /// plan requires detaching previously hardlinked files (either because of a
    /// writes-beside project scope like `@prisma/client` or because the active
    /// `package-import-method` disallows hardlinks for a CAS-backed package).
    pub fn requires_reuse_detach(&self, target: &V2Target) -> bool {
        project_store::project_scope_requires_reuse_detach(target, self.defer_script_detach)
            || (target.target.materialization == Materialization::CasBacked
                && !self.package_import_method.allows_hardlinks())
    }

    /// Whether reusing an existing project-local entry for `target` under this
    /// plan requires project-scoped hardlink detachment (`@prisma/client`).
    pub fn requires_project_scope_reuse_detach(&self, target: &V2Target) -> bool {
        project_store::project_scope_requires_reuse_detach(target, self.defer_script_detach)
    }

    /// Whether a reuse detach on `target` must always walk every file rather
    /// than trusting an O(1) `package.json` `nlink == 1` probe.
    pub fn requires_full_reuse_detach_walk(&self, target: &V2Target) -> bool {
        self.import_method_tightened
            || project_store::project_scope_requires_reuse_detach(target, self.defer_script_detach)
    }

    /// Defer the per-member additive hidden-fallback write in a shared
    /// recursive workspace install until the single pre-commit workspace pass.
    /// Callers MUST set this only when neither dependency auto-build nor
    /// member lifecycle scripts will run before the pre-commit reconcile.
    pub fn with_defer_hidden_fallback(mut self, defer: bool) -> Self {
        self.defer_hidden_fallback = defer;
        self
    }

    /// Whether the active virtual store mode supports fused cold extraction
    /// directly during download/extraction into `<LPM_HOME>/store/v2/links/`.
    pub const fn supports_fused_cold_extract() -> bool {
        false
    }

    /// Whether `mode` supports fused cold extraction directly into `links/<graph-key>/`.
    pub const fn supports_fused_cold_extract_for_mode(mode: VirtualStoreMode) -> bool {
        matches!(mode, VirtualStoreMode::Global)
    }

    /// The hidden fallback `.bin/` shims add to `NODE_PATH`, if the plan has one.
    fn hidden_node_path_for_bins(&self) -> Option<PathBuf> {
        (self.linker_mode == LinkerMode::Linked && !self.strict_hoist).then(|| {
            if self.virtual_store_mode == VirtualStoreMode::Global {
                self.workspace_fallback_root.as_ref().map_or_else(
                    || project_store::project_hidden_node_modules_dir(&self.project_dir),
                    |root| root.join(PROJECT_HIDDEN_NODE_MODULES),
                )
            } else {
                self.virtual_store_root.join(PROJECT_HIDDEN_NODE_MODULES)
            }
        })
    }

    /// Reconcile the hidden fallback of a project that shares it with no other
    /// importer. A global-mode importer that does share one only adds to it:
    /// [`reconcile_global_workspace_hidden_fallback`] settles it once every
    /// importer has recorded its packages.
    fn reconcile_own_hidden_fallback(
        &self,
        targets: &[Arc<V2Target>],
        prune_unlisted: bool,
        observed_no_optional_peers: Option<&HashSet<String>>,
        observed_optional_peer_names: Option<&HashMap<String, Vec<String>>>,
        use_cached_manifest_hints: bool,
    ) -> Result<usize, LpmError> {
        if self.virtual_store_mode == VirtualStoreMode::Global {
            return project_store::reconcile_global_hidden_fallback(
                &self.project_dir,
                &self.virtual_store_root,
                targets,
                &self.key_map,
                self.strict_hoist || self.linker_mode != LinkerMode::Linked,
                self.workspace_fallback_root.as_deref(),
                observed_no_optional_peers,
                observed_optional_peer_names,
                use_cached_manifest_hints,
            );
        }
        project_store::reconcile_hidden_fallback_node_modules(
            &self.virtual_store_root,
            targets,
            &self.key_map,
            self.linker_mode,
            self.strict_hoist,
            prune_unlisted,
            observed_no_optional_peers,
            observed_optional_peer_names,
            use_cached_manifest_hints,
        )
    }

    /// Return the exact materialization key derived for `target`.
    pub fn graph_key_for(&self, target: &V2Target) -> Result<Arc<GraphKey>, LpmError> {
        self.key_map.get_for(target).cloned().ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store linker: missing graph key for {}@{} (key map pre-pass failed)",
                target.target.name, target.target.version
            ))
        })
    }

    /// Build a [`lpm_store::v2::FusedLinkSpec`] for `target` when using the
    /// machine-global virtual store (`VirtualStoreMode::Global`). Project-local
    /// virtual store entries materialize from `objects/<sri>/` into
    /// `<project>/node_modules/.lpm/<graph-key>/` and return `Ok(None)`.
    pub fn fused_link_spec_for(
        &self,
        target: &V2Target,
        store: &Store,
    ) -> Result<Option<lpm_store::v2::FusedLinkSpec>, LpmError> {
        if self.virtual_store_mode != VirtualStoreMode::Global
            || target.target.materialization != Materialization::CasBacked
            || target.target.patch_fingerprint.is_some()
        {
            return Ok(None);
        }
        let Some(graph_key) = self.key_map.get_for(target) else {
            return Ok(None);
        };
        let deps = collect_dep_links(target, &self.key_map)?;
        let spec = lpm_store::v2::FusedLinkSpec {
            graph_key: Arc::clone(graph_key),
            deps,
            platform: Arc::clone(&self.meta_platform),
        };
        if !store.can_fuse_cold_extract(&spec) {
            return Ok(None);
        }
        Ok(Some(spec))
    }

    /// Are all targets ready for the event-driven path? True iff every
    /// `LinkTarget.peers` is already populated (resolver-threaded
    /// greedy-fusion path) and `ensure_peer_context` made no
    /// modifications. This helper cannot distinguish current-schema
    /// lockfiles whose empty peer sets are authoritative from legacy
    /// callers whose empty peer sets are unknown; install.rs therefore
    /// gates those lockfile fast paths with the lockfile schema
    /// version. When peer context is unknown, callers should fall back
    /// to the serial wrapper [`link_packages_v2`] — deriving peers from
    /// `objects/<sri>/package.json` requires the object to be
    /// extracted before [`link_v2_prepare`] runs.
    pub fn all_targets_have_resolver_threaded_peers(targets: &[V2Target]) -> bool {
        // Empty install set is event-driven-safe (zero work to dispatch).
        // Targets with declared peers but resolver-empty peers indicate
        // the lockfile-fast-path; those need ensure_peer_context to
        // read from extracted package.json — incompatible with the
        // pre-fetch prepare phase.
        targets.iter().all(|v2t| {
            // A target has "no peer context required" iff it either
            // has populated peers OR its package declares zero peer
            // dependencies. We can't cheaply prove the latter without
            // reading package.json, so be conservative: only the
            // resolver-threaded shape qualifies.
            !v2t.target.peers.is_empty() || target_declares_no_peers(&v2t.target)
        })
    }
}

impl Drop for LinkPlanV2 {
    fn drop(&mut self) {
        // Best-effort flush for any plan that owns its own pending batch
        // (isolated installs and standalone member installs targeting a shared
        // store) if dropped after partial `link_v2_one` progress without
        // reaching `link_v2_finalize`. Coordinator-backed batches are flushed
        // once by the workspace coordinator.
        if self.virtual_store_mode == VirtualStoreMode::Local
            && !self.has_external_store_index
            && self.virtual_store_root.is_dir()
        {
            let _ = self.flush_pending_store_index();
        }
    }
}

/// Heuristic: does this target carry no peer-context information that
/// `ensure_peer_context` would need to discover? Today the only signal
/// available without disk I/O is `peers.is_empty()` plus a "best-effort
/// trust-the-resolver" path. Used by
/// [`LinkPlanV2::all_targets_have_resolver_threaded_peers`] to gate
/// the event-driven dispatch.
fn target_declares_no_peers(_target: &LinkTarget) -> bool {
    // Conservative default: if the resolver didn't thread peers, we
    // can't tell whether the package declares peers without reading
    // its package.json. Return false so the caller falls back to the
    // serial path.
    false
}

/// Materialize the install set under the v2 or v3 virtual-store layout.
///
/// Returns a [`LinkResult`] in the same shape v1 produces so the
/// install pipeline's reporting / lockfile-write paths don't branch.
/// Counts:
/// - `linked`: number of link entries newly populated this call.
/// - `symlinked`: number of project-side `node_modules/<root>` symlinks created.
/// - `bin_linked`: number of `.bin/<cmd>` shims created.
/// - `self_referenced`: `true` iff a `node_modules/<self_pkg_name>`
///   symlink to the project root was created.
/// - `materialized`: vector of [`MaterializedPackage`] entries.
pub fn link_packages_v2(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    self_package_name: Option<&str>,
) -> Result<LinkResult, LpmError> {
    link_packages_v2_with_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        self_package_name,
        &[],
    )
}

/// Materialize the v2 install set and project-local compatibility islands
/// for the direct packages that own the requested binary names.
pub fn link_packages_v2_with_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    self_package_name: Option<&str>,
    compatibility_bin_names: &[String],
) -> Result<LinkResult, LpmError> {
    let plan = link_v2_prepare_with_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        compatibility_bin_names,
    )?;
    link_packages_v2_with_plan(project_dir, plan, store, self_package_name)
}

/// Materialize the v2 install set using authoritative peer edges (skipping
/// fallback peer derivation from package manifests).
pub fn link_packages_v2_with_authoritative_peer_context_and_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    self_package_name: Option<&str>,
    compatibility_bin_names: &[String],
) -> Result<LinkResult, LpmError> {
    let plan = link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        compatibility_bin_names,
    )?;
    link_packages_v2_with_plan(project_dir, plan, store, self_package_name)
}

pub fn link_packages_v2_with_plan(
    project_dir: &Path,
    plan: LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
) -> Result<LinkResult, LpmError> {
    if plan.linker_mode == LinkerMode::Hoisted {
        return flat_hoist::link_packages_flat_hoisted(
            project_dir,
            &plan,
            store,
            self_package_name,
        );
    }
    let augmented_slice = &plan.augmented_targets[..];

    // Materialize link entries in parallel for installs above the
    // threshold.
    //
    // **Atomicity invariant.** `populate_link_entry` serializes writers
    // for each graph key, stages into a private sibling, and publishes
    // the complete entry with an atomic rename.
    //
    // **Threshold.** Rayon's global thread pool spin-up cost is
    // measurable (~3-5 ms first call); for small installs the
    // sequential loop is cheaper. 32 is the cross-over point on
    // macOS APFS — below that, the thread-pool overhead exceeds
    // the parallelism gain.
    use std::sync::atomic::{AtomicUsize, Ordering};

    let linked_count_atomic = AtomicUsize::new(0);
    let materialize_one = |v2t: &Arc<V2Target>| -> Result<MaterializedPackage, LpmError> {
        if let Some((mat, _)) = link_v2_try_warm_hit(&plan, v2t, store)? {
            return Ok(mat);
        }
        let (mat, fresh) = link_v2_one(&plan, v2t, store)?;
        if fresh {
            linked_count_atomic.fetch_add(1, Ordering::Relaxed);
        }
        Ok(mat)
    };
    let materialized: Vec<MaterializedPackage> =
        if augmented_slice.len() > V2_LINK_PARALLEL_THRESHOLD {
            let workers = lpm_common::resources::effective_cpu_count()
                .clamp(1, 8)
                .min(augmented_slice.len());
            let next_idx = AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<Result<MaterializedPackage, LpmError>>>> = (0
                ..augmented_slice.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let run_worker = || {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= augmented_slice.len() {
                        break;
                    }
                    let result = materialize_one(&augmented_slice[idx]);
                    *slots[idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
                }
            };
            std::thread::scope(|scope| {
                for _ in 1..workers {
                    let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
                }
                run_worker();
            });
            let res: Result<Vec<_>, _> = slots
                .into_iter()
                .map(|slot| {
                    slot.into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .unwrap_or_else(|| {
                            Err(LpmError::Internal(
                                "parallel link worker dropped target slot".into(),
                            ))
                        })
                })
                .collect();
            match res {
                Ok(items) => items,
                Err(error) => {
                    let _ = plan.flush_pending_store_index();
                    return Err(error);
                }
            }
        } else {
            match augmented_slice
                .iter()
                .map(materialize_one)
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(items) => items,
                Err(error) => {
                    let _ = plan.flush_pending_store_index();
                    return Err(error);
                }
            }
        };
    let linked_count = linked_count_atomic.into_inner();

    let finalize =
        link_v2_finalize_inner(project_dir, &plan, store, self_package_name, false, true)?;

    Ok(LinkResult {
        linked: linked_count,
        symlinked: finalize.symlinked,
        bin_linked: finalize.bin_count,
        skipped: augmented_slice.len().saturating_sub(linked_count),
        self_referenced: finalize.self_referenced,
        materialized,
    })
}

/// Recreate only the project-side v2 wiring for link entries that
/// already exist.
///
/// Used after lifecycle scripts mutate a materialized package. Unlike
/// [`link_packages_v2_with_compatibility_bin_names`], this path never
/// calls `Store::populate_link_entry`, so generated files written by a
/// build step are still present when `.bin` shims are refreshed.
pub fn finalize_existing_link_entries_with_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    self_package_name: Option<&str>,
    compatibility_bin_names: &[String],
) -> Result<LinkResult, LpmError> {
    let plan = link_v2_prepare_with_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        compatibility_bin_names,
    )?;
    finalize_existing_link_entries_with_plan(project_dir, &plan, store, self_package_name)
}

/// Recreate only the project-side v2 wiring for link entries that already
/// exist, trusting the targets' peer edges as authoritative.
pub fn finalize_existing_link_entries_with_authoritative_peer_context_and_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    self_package_name: Option<&str>,
    compatibility_bin_names: &[String],
) -> Result<LinkResult, LpmError> {
    let plan = link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        compatibility_bin_names,
    )?;
    finalize_existing_link_entries_with_plan(project_dir, &plan, store, self_package_name)
}

/// Reconciles the standalone hidden fallback directory
/// (`<project>/node_modules/.lpm/node_modules/`) over `kept_targets` using the
/// existing `plan.key_map`, without changing any surviving target's `GraphKey`
/// or touching shared workspace stores.
pub fn reconcile_standalone_hidden_fallback_for_kept_targets(
    plan: &LinkPlanV2,
    kept_targets: &[Arc<V2Target>],
) -> Result<usize, LpmError> {
    if plan.is_shared_workspace_store {
        return Ok(0);
    }
    plan.reconcile_own_hidden_fallback(kept_targets, true, None, None, false)
}

pub fn finalize_existing_link_entries_with_plan(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
) -> Result<LinkResult, LpmError> {
    if plan.linker_mode == LinkerMode::Hoisted {
        return flat_hoist::refresh_flat_hoisted_bins(project_dir, plan, self_package_name);
    }
    let materialized = existing_link_entry_packages(plan, store)?;
    let skipped = plan.augmented_targets.len();
    let finalize = link_v2_finalize_inner(project_dir, plan, store, self_package_name, true, true)?;

    Ok(LinkResult {
        linked: 0,
        symlinked: finalize.symlinked,
        bin_linked: finalize.bin_count,
        skipped,
        self_referenced: finalize.self_referenced,
        materialized,
    })
}

/// Step 1 of the event-driven v2 link API.
///
/// Runs the post-resolve, pre-fetch work that does not mutate project state:
/// 1. [`ensure_peer_context`] — best-effort fill-in for targets whose
///    [`LinkTarget::peers`] arrived empty. Reads `package.json` from
///    extracted `objects/<sri>/`. Pre-fetch callers that already have
///    authoritative peer context should use
///    [`link_v2_prepare_with_authoritative_peer_context`] instead of
///    doing this disk fallback.
/// 2. [`derive_graph_keys`] — computes the
///    `(name, version, wrapper_id) → GraphKey` map. Pure compute over
///    in-memory targets, no I/O. Multi-source-same-coords collisions
///    surface as a hard error here.
///
/// Returns a [`LinkPlanV2`] handed by reference into the per-package
/// and finalize phases.
pub fn link_v2_prepare(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_with_compatibility_bin_names(project_dir, targets, store, linker_mode, &[])
}

/// Step 1 of the event-driven v2 link API with requested compatibility
/// roots derived from project script binary names.
pub fn link_v2_prepare_with_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    compatibility_bin_names: &[String],
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_inner(
        project_dir,
        targets,
        store,
        linker_mode,
        PeerContextMode::DeriveMissing,
        compatibility_bin_names,
        None,
    )
}

pub fn link_v2_prepare_with_compatibility_bin_names_and_graph_key_cache(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    compatibility_bin_names: &[String],
    graph_key_cache: &GraphKeyCache,
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_inner(
        project_dir,
        targets,
        store,
        linker_mode,
        PeerContextMode::DeriveMissing,
        compatibility_bin_names,
        Some(graph_key_cache),
    )
}

/// Step 1 of the event-driven v2 link API when the caller has already
/// supplied authoritative per-target peer context.
///
/// This is for current-schema lockfile warm installs: the lockfile
/// records resolved peers for each package, and an empty list means
/// "no resolved peers" rather than "unknown". Skipping
/// [`ensure_peer_context`] avoids reading and pre-scanning
/// `objects/<sri>/package.json` for every no-peer package on the warm
/// path.
pub fn link_v2_prepare_with_authoritative_peer_context(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
        project_dir,
        targets,
        store,
        linker_mode,
        &[],
    )
}

/// Step 1 of the event-driven v2 link API with authoritative peer context
/// and requested compatibility roots derived from project script binary names.
pub fn link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    compatibility_bin_names: &[String],
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_inner(
        project_dir,
        targets,
        store,
        linker_mode,
        PeerContextMode::TrustTargets,
        compatibility_bin_names,
        None,
    )
}

pub fn link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names_and_graph_key_cache(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    compatibility_bin_names: &[String],
    graph_key_cache: &GraphKeyCache,
) -> Result<LinkPlanV2, LpmError> {
    link_v2_prepare_inner(
        project_dir,
        targets,
        store,
        linker_mode,
        PeerContextMode::TrustTargets,
        compatibility_bin_names,
        Some(graph_key_cache),
    )
}

enum PeerContextMode {
    DeriveMissing,
    TrustTargets,
}

/// Give scriptable/native targets their `runtime_abi` and `script_scope`, and
/// take both off all others, so pure-JS packages continue sharing a single
/// virtual-store entry. Runs only when at least one target carries either, so
/// uniform projects on a local store perform zero extra checks.
///
/// A script writes into the entry it runs in. In an entry the global store
/// shares, its output would reach projects that run another Node version or
/// that don't allow the script.
fn scope_scriptable_targets(targets: &mut [V2Target], store: &Store, linker_mode: LinkerMode) {
    for target in targets {
        let script_scope = target
            .script_scope
            .take()
            .filter(|_| linker_mode != LinkerMode::Hoisted);
        if target.runtime_abi.is_none() && script_scope.is_none() {
            continue;
        }
        if !may_have_lifecycle_scripts(target, store) {
            target.runtime_abi = None;
        } else if target.target.materialization == Materialization::CasBacked
            && target.project_scope.is_none()
        {
            target.project_scope = script_scope;
        }
    }
}

fn may_have_lifecycle_scripts(target: &V2Target, store: &Store) -> bool {
    if target.known_no_lifecycle_scripts() {
        return false;
    }
    let source_dir = if target.target.materialization == Materialization::CasBacked {
        target
            .warm_object_hints
            .as_ref()
            .and_then(|h| h.source_dir.clone())
            .or_else(|| store.paths().resolved_object_dir(&target.source_sri).ok())
    } else {
        Some(target.target.store_path.clone())
    };
    source_dir.is_none_or(|dir| !dir.is_dir() || v2_target_has_lifecycle_scripts(&dir))
}

fn v2_target_has_lifecycle_scripts(source_dir: &Path) -> bool {
    match source_dir.join("binding.gyp").symlink_metadata() {
        Ok(_) => return true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    let raw = match lpm_common::read_text_file_capped_nofollow(
        &source_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return false,
        Err(_) => return true,
    };
    #[derive(serde::Deserialize)]
    struct LifecycleScriptsOnly {
        #[serde(default)]
        scripts: Option<LifecycleScriptFields>,
    }
    #[derive(serde::Deserialize)]
    struct LifecycleScriptFields {
        preinstall: Option<String>,
        install: Option<String>,
        postinstall: Option<String>,
    }
    let Ok(parsed) = serde_json::from_str::<LifecycleScriptsOnly>(&raw) else {
        return true;
    };
    parsed.scripts.is_some_and(|s| {
        [s.preinstall, s.install, s.postinstall]
            .into_iter()
            .flatten()
            .any(|v| !v.trim().is_empty())
    })
}

fn link_v2_prepare_inner(
    project_dir: &Path,
    targets: Vec<V2Target>,
    store: &Store,
    linker_mode: LinkerMode,
    peer_context: PeerContextMode,
    _compatibility_bin_names: &[String],
    graph_key_cache: Option<&GraphKeyCache>,
) -> Result<LinkPlanV2, LpmError> {
    // Top-level linker-stage span. Visible in Tracy with
    // `--features tracy`; filtered at INFO level so it's essentially
    // free in regular builds.
    let _span = tracing::info_span!("linker.prepare", target_count = targets.len(),).entered();
    let mut augmented_targets = targets;
    if matches!(peer_context, PeerContextMode::DeriveMissing) {
        ensure_peer_context(&mut augmented_targets, store)?;
    }
    ensure_exact_edge_targets(&mut augmented_targets)?;
    scope_scriptable_targets(&mut augmented_targets, store, linker_mode);
    let platform = PlatformTuple::current();
    let linker_tag = match linker_mode {
        LinkerMode::Isolated => LinkerModeTag::Isolated,
        LinkerMode::Linked | LinkerMode::Hoisted => LinkerModeTag::Hoisted,
    };
    let augmented_targets: Vec<Arc<V2Target>> =
        augmented_targets.into_iter().map(Arc::new).collect();
    let (key_map, duplicate_graph_keys) = if linker_mode == LinkerMode::Hoisted {
        // Flat hoisted mode materializes physical directories directly from CAS
        // objects and does not use virtual-store graph keys.
        (KeyMap::default(), HashSet::new())
    } else {
        let key_map =
            derive_graph_keys(&augmented_targets, &platform, linker_tag, graph_key_cache)?;
        let mut seen_keys: HashMap<&str, &[u8; 32]> =
            HashMap::with_capacity(augmented_targets.len());
        let mut duplicate_graph_keys: HashSet<String> = HashSet::new();
        for v2t in &augmented_targets {
            if let Some(key) = key_map.get_for(v2t) {
                let digest = key.digest();
                match seen_keys.get(key.dir_name()) {
                    Some(&existing_digest) if existing_digest != digest => {
                        return Err(LpmError::Store(format!(
                            "virtual-store linker: short graph-key directory collision for '{}' ({} vs {})",
                            key.dir_name(),
                            hex::encode(existing_digest),
                            key.digest_hex()
                        )));
                    }
                    Some(_) => {
                        duplicate_graph_keys.insert(key.dir_name().to_owned());
                    }
                    None => {
                        seen_keys.insert(key.dir_name(), digest);
                    }
                }
            }
        }
        (key_map, duplicate_graph_keys)
    };
    let meta_platform = Arc::new(LinkMetaPlatform {
        os: platform.os.clone(),
        cpu: platform.cpu.clone(),
        libc: platform.libc.clone(),
    });
    let (virtual_store_root, is_shared_workspace_store) =
        project_store::resolve_virtual_store_root(project_dir);
    Ok(LinkPlanV2 {
        project_dir: project_dir.to_path_buf(),
        virtual_store_root,
        virtual_store_mode: VirtualStoreMode::Local,
        workspace_fallback_root: None,
        is_shared_workspace_store,
        augmented_targets,
        key_map,
        platform,
        meta_platform,
        linker_mode,
        strict_hoist: false,
        virtual_store_ready: std::sync::Mutex::new(None),
        virtual_store_ready_fast: std::sync::OnceLock::new(),
        duplicate_graph_keys,
        reserved_root_slots: HashSet::new(),
        trust_existing_local_store: true,
        defer_store_pruning: false,
        defer_script_detach: false,
        package_import_method: lpm_common::PackageImportMethod::Auto,
        import_method_tightened: false,
        defer_hidden_fallback: false,
        single_flight_shared_store: false,
        shared_store_created_fresh: false,
        pending_store_index: Arc::new(lpm_store::v2::PendingStoreIndex::new()),
        has_external_store_index: false,
        observed_no_optional_peers: std::sync::Mutex::new(HashSet::new()),
        observed_optional_peer_names: std::sync::Mutex::new(HashMap::new()),
        observed_no_bin: std::sync::Mutex::new(HashSet::new()),
    })
}

/// Step 2 of the event-driven v2 link API.
///
/// Materializes a single link entry in the active store's `links/<key>/`
/// from a precomputed [`LinkPlanV2`]. Idempotent — concurrent calls
/// for the same graph key serialize through the virtual store's
/// atomic-rename machinery.
///
/// Returns `(MaterializedPackage, freshly_populated)` so the caller can
/// distinguish cache hits from new materializations for telemetry.
/// Safe to call from any thread; safe to call concurrently for
/// distinct targets.
///
/// **Object precondition.** `<store>/objects/<source_sri>/` must already
/// be populated by `Store::extract_object_from_bytes` before this
/// function is called for `target`. Calling earlier returns an error
/// from `populate_link_entry`'s materialization step.
pub fn link_v2_one(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
) -> Result<(MaterializedPackage, bool), LpmError> {
    link_v2_one_with_timings(plan, target, store)
        .map(|(materialized, freshly_populated, _)| (materialized, freshly_populated))
}

#[cfg(target_os = "macos")]
const DEFAULT_V2_LINK_PARALLEL_THRESHOLD: usize = 12;
#[cfg(not(target_os = "macos"))]
const DEFAULT_V2_LINK_PARALLEL_THRESHOLD: usize = 8;

/// Minimum target count before virtual-store link materialization fans out on
/// rayon. Below this threshold, thread-pool overhead exceeds parallelism gains.
pub const V2_LINK_PARALLEL_THRESHOLD: usize = DEFAULT_V2_LINK_PARALLEL_THRESHOLD;

pub fn link_v2_one_with_timings(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
) -> Result<(MaterializedPackage, bool, lpm_store::v2::LinkEntryTimings), LpmError> {
    link_v2_one_inner(plan, target, store, None, false)
}

/// Materialize one virtual-store link entry, invoking `post_stage(staging_package_dir, pristine_object_dir)`
/// inside the store's private staging directory before the atomic rename into
/// `v2/links/<graph_key>`.
pub fn link_v2_one_with_post_stage<F>(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
    mut post_stage: F,
) -> Result<(MaterializedPackage, bool), LpmError>
where
    F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
{
    link_v2_one_inner(plan, target, store, Some(&mut post_stage), false)
        .map(|(materialized, freshly_populated, _)| (materialized, freshly_populated))
}

/// Force an atomic re-stage of one virtual-store link entry through
/// `post_stage` inside a private staging directory before swapping it in.
pub fn link_v2_one_with_post_stage_force_restage<F>(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
    mut post_stage: F,
) -> Result<(MaterializedPackage, bool), LpmError>
where
    F: FnMut(&Path, &Path) -> Result<bool, LpmError>,
{
    link_v2_one_inner(plan, target, store, Some(&mut post_stage), true)
        .map(|(materialized, freshly_populated, _)| (materialized, freshly_populated))
}

/// Materialize `target`'s global-store entry with the package files of
/// `existing`, another entry of the same package that differs only in what it
/// links to. Build output and applied patches carry over, so nothing has to run
/// again, and `existing` itself stays as the projects that use it know it.
pub fn link_v2_one_with_files_of(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
    existing: &GraphKey,
) -> Result<(), LpmError> {
    const BUILD_MARKER: &str = ".lpm-built";
    let key = plan.graph_key_for(target)?;
    let source_package = store.paths().link_package_dir(existing);
    let own_package = store.paths().link_package_dir(&key);
    let source_is_built = source_package.join(BUILD_MARKER).is_file();
    let own_is_built = own_package.join(BUILD_MARKER).is_file();
    if target.target.patch_fingerprint.is_none()
        && (own_is_built || !source_is_built)
        && (own_package.is_dir() || !existing.is_unshared())
    {
        return link_v2_one(plan, target, store).map(|_| ());
    }

    let _source_unchanged = store.acquire_build_entry_read_lock(&existing.digest_hex())?;
    let source_node_modules = store.paths().link_dir(existing).join("node_modules");
    let depends_on_own_name = target
        .target
        .dependencies
        .iter()
        .any(|dependency| dependency.local == target.target.name);
    let copy_files = |staging: &Path, _pristine: &Path| -> Result<bool, LpmError> {
        // A dependency with the package's own name is linked inside the package,
        // and the staged link is the one that fits this entry.
        let nested = staging.join("node_modules").join(&target.target.name);
        let nested_target = depends_on_own_name
            .then(|| std::fs::read_link(&nested).ok())
            .flatten();
        lpm_common::symlink::remove_path_entry(staging)?;
        crate::materialize::copy_dir_recursive(&source_package, staging, true)?;
        if nested
            .symlink_metadata()
            .is_ok_and(|meta| lpm_common::symlink::is_symlink_or_junction(&meta))
        {
            lpm_common::symlink::remove_path_entry(&nested)?;
        }
        if let Some(nested_target) = nested_target {
            if let Some(parent) = nested.parent() {
                std::fs::create_dir_all(parent)?;
            }
            lpm_common::symlink::create_dir_symlink_or_junction(&nested_target, &nested)?;
        }
        // Only an entry that belongs to one project may hold such files. In a
        // shared one they count as damage.
        if key.is_unshared()
            && let Some(staged_node_modules) = staging
                .ancestors()
                .nth(target.target.name.split('/').count())
        {
            copy_files_beside_package(
                &source_node_modules,
                staged_node_modules,
                &target.target.name,
            )?;
        }
        Ok(true)
    };
    if own_package.is_dir() {
        link_v2_one_with_post_stage_force_restage(plan, target, store, copy_files)?;
    } else {
        link_v2_one_with_post_stage(plan, target, store, copy_files)?;
    }
    Ok(())
}

/// Copy what a generator wrote beside `package_name`, such as
/// `.prisma/client`: every real file or folder there, since dependencies are
/// links.
fn copy_files_beside_package(
    source_node_modules: &Path,
    staged_node_modules: &Path,
    package_name: &str,
) -> Result<(), LpmError> {
    for entry in std::fs::read_dir(source_node_modules)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let meta = entry.path().symlink_metadata()?;
        if lpm_common::symlink::is_symlink_or_junction(&meta) || name_str == package_name {
            continue;
        }
        let destination = staged_node_modules.join(&name);
        if name_str.starts_with('@') && meta.is_dir() {
            let scoped_name = package_name
                .strip_prefix(name_str.as_ref())
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or_default();
            std::fs::create_dir_all(&destination)?;
            copy_files_beside_package(&entry.path(), &destination, scoped_name)?;
        } else if meta.is_dir() {
            crate::materialize::copy_dir_recursive(&entry.path(), &destination, true)?;
        } else {
            std::fs::copy(entry.path(), &destination)?;
        }
    }
    Ok(())
}

type PostStageHook<'a> = &'a mut dyn FnMut(&Path, &Path) -> Result<bool, LpmError>;

#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "link_one",
    skip_all
)]
fn link_v2_one_inner(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
    post_stage: Option<PostStageHook<'_>>,
    force_restage: bool,
) -> Result<(MaterializedPackage, bool, lpm_store::v2::LinkEntryTimings), LpmError> {
    let _span = tracing::info_span!(
        "linker.one",
        name = %target.target.name,
        version = %target.target.version,
    )
    .entered();
    let post_stage_used = post_stage.is_some();
    let (entry, destination) = if plan.virtual_store_mode == VirtualStoreMode::Global {
        let entry = populate_global_link_entry(
            target,
            store,
            &plan.key_map,
            &plan.meta_platform,
            post_stage,
            force_restage,
        )?;
        let dest = store.paths().link_package_dir(&entry.key);
        (entry, dest)
    } else {
        let ready_state = plan.ensure_store_ready(store)?;
        let store_created_fresh = ready_state.created_fresh
            || (plan.is_shared_workspace_store && plan.shared_store_created_fresh);
        let direct_stage_eligible = store_created_fresh
            && (!plan.is_shared_workspace_store || plan.single_flight_shared_store)
            && post_stage.is_none()
            && !force_restage
            && !store.force_reverify()
            && plan
                .key_map
                .get_for(target)
                .is_some_and(|key| plan.key_is_unique_in_plan(key.dir_name()));
        let entry = project_store::populate_project_link_entry(
            &plan.virtual_store_root,
            target,
            store,
            &plan.key_map,
            &plan.meta_platform,
            post_stage,
            force_restage,
            plan.trust_existing_local_store,
            plan.defer_script_detach,
            ready_state,
            direct_stage_eligible,
            &plan.pending_store_index,
        )?;
        let dest = project_store::link_package_dir_in(&plan.virtual_store_root, &entry.key);
        (entry, dest)
    };
    if entry.freshly_populated
        && !post_stage_used
        && target.target.patch_fingerprint.is_none()
        && target.target.materialization == Materialization::CasBacked
        && target.known_no_lifecycle_scripts()
    {
        if target
            .warm_object_hints
            .as_ref()
            .is_some_and(|h| h.no_optional_peers)
            || target
                .fresh_object
                .as_ref()
                .is_some_and(|obj| obj.no_optional_peers())
        {
            plan.observed_no_optional_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(entry.key.dir_name().to_owned());
        } else if let Some(names) = target
            .verified_object_integrity
            .as_ref()
            .and_then(|v| v.optional_peer_names())
            .or_else(|| {
                target
                    .fresh_object
                    .as_ref()
                    .and_then(|obj| obj.optional_peer_names())
            })
        {
            plan.observed_optional_peer_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(entry.key.dir_name().to_owned(), names.to_vec());
        }
        if reconcile::is_direct(&target.target)
            && (target
                .verified_object_integrity
                .as_ref()
                .and_then(|v| v.has_bin())
                == Some(false)
                || target.fresh_object.as_ref().and_then(|obj| obj.has_bin()) == Some(false))
        {
            plan.observed_no_bin
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(entry.key.dir_name().to_owned());
        }
        store.mark_verified_scriptless_pkg_dir(destination.clone());
    }
    let mat = MaterializedPackage {
        instance_id: Some(target.instance_id),
        name: target.target.name.clone(),
        version: target.target.version.clone(),
        analysis_source: None,
        destination,
    };
    Ok((mat, entry.freshly_populated, entry.timings))
}

/// Observed `package.json` metadata captured during a warm hit without extra
/// `stat` calls.
#[derive(Debug, Clone, Copy, Default)]
pub struct WarmHitObservedMeta {
    pub pkg_json_ino: Option<u64>,
    pub pkg_json_mtime_nanos: Option<i128>,
    pub pkg_json_readonly: bool,
}

/// Fast warm check for a single `V2Target` already materialized inside
/// `plan.virtual_store_root`.
pub fn link_v2_try_warm_hit(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
) -> Result<Option<(MaterializedPackage, lpm_store::v2::LinkEntryTimings)>, LpmError> {
    Ok(
        link_v2_try_warm_hit_with_meta(plan, target, store)?
            .map(|(mat, timings, _)| (mat, timings)),
    )
}

/// Variant of [`link_v2_try_warm_hit`] that also returns the live `package.json`
/// metadata already observed during reuse validation.
pub fn link_v2_try_warm_hit_with_meta(
    plan: &LinkPlanV2,
    target: &V2Target,
    store: &Store,
) -> Result<
    Option<(
        MaterializedPackage,
        lpm_store::v2::LinkEntryTimings,
        WarmHitObservedMeta,
    )>,
    LpmError,
> {
    let start = std::time::Instant::now();
    if plan.import_method_tightened && !plan.package_import_method.allows_reflink() {
        return Ok(None);
    }
    if plan.virtual_store_mode == VirtualStoreMode::Global {
        if target.target.materialization != Materialization::CasBacked
            || target.target.patch_fingerprint.is_some()
        {
            return Ok(None);
        }
        let Some(key) = plan.key_map.get_for(target) else {
            return Ok(None);
        };
        if !store.has_warm_link_candidate(key) {
            return Ok(None);
        }
        let deps = collect_dep_links(target, &plan.key_map)?;
        let Some((_link_dir, pkg_dir)) = store.try_warm_link_hit(key, &target.source_sri, &deps)
        else {
            return Ok(None);
        };
        if plan.requires_reuse_detach(target) {
            crate::platform::detach_package_hardlinks_if_needed(
                &pkg_dir,
                plan.requires_full_reuse_detach_walk(target),
            )?;
        }
        let elapsed_ms = start.elapsed().as_millis();
        let mat = MaterializedPackage {
            instance_id: Some(target.instance_id),
            name: target.target.name.clone(),
            version: target.target.version.clone(),
            analysis_source: None,
            destination: pkg_dir,
        };
        return Ok(Some((
            mat,
            lpm_store::v2::LinkEntryTimings {
                total_ms: elapsed_ms,
                reuse_check_ms: elapsed_ms,
                ..Default::default()
            },
            WarmHitObservedMeta::default(),
        )));
    }
    let ready_state = plan.virtual_store_ready_fast.get().cloned().or_else(|| {
        plan.virtual_store_ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    let Some((pkg_dir, meta)) = project_store::try_warm_project_link_hit(
        &plan.virtual_store_root,
        target,
        store,
        &plan.key_map,
        plan.trust_existing_local_store,
        ready_state.as_ref().and_then(|s| s.store_index.as_deref()),
        Some(&plan.pending_store_index),
    )?
    else {
        return Ok(None);
    };
    if plan.requires_reuse_detach(target) {
        crate::platform::detach_package_hardlinks_if_needed(
            &pkg_dir,
            plan.requires_full_reuse_detach_walk(target),
        )?;
    }
    let elapsed_ms = start.elapsed().as_millis();
    let mat = MaterializedPackage {
        instance_id: Some(target.instance_id),
        name: target.target.name.clone(),
        version: target.target.version.clone(),
        analysis_source: None,
        destination: pkg_dir,
    };
    Ok(Some((
        mat,
        lpm_store::v2::LinkEntryTimings {
            total_ms: elapsed_ms,
            reuse_check_ms: elapsed_ms,
            ..Default::default()
        },
        WarmHitObservedMeta {
            pkg_json_ino: meta.pkg_json_ino,
            pkg_json_mtime_nanos: meta.pkg_json_mtime_nanos,
            pkg_json_readonly: meta.pkg_json_readonly,
        },
    )))
}

/// Local per-worker accumulator for verified warm-hit manifest hints so
/// parallel probe workers merge into [`LinkPlanV2`] and [`Store`] once per
/// chunk instead of locking per package.
#[derive(Debug, Default)]
pub struct WarmHitHintsBatch {
    no_optional_peers: Vec<String>,
    optional_peer_names: Vec<(String, Vec<String>)>,
    no_bin: Vec<String>,
    scriptless_pkg_dirs: Vec<PathBuf>,
}

impl WarmHitHintsBatch {
    pub fn is_empty(&self) -> bool {
        self.no_optional_peers.is_empty()
            && self.optional_peer_names.is_empty()
            && self.no_bin.is_empty()
            && self.scriptless_pkg_dirs.is_empty()
    }
}

impl LinkPlanV2 {
    /// Collects verified `ObjectRecord` manifest hints for a warm-hit target
    /// into a worker-local [`WarmHitHintsBatch`].
    ///
    /// Security invariant: only trusts immutable Linux read-only hardlink
    /// manifests whose live `(ino, readonly_mode, mtime)` still match the
    /// authoritative object store record verbatim. Mutable materialized
    /// manifests (macOS reflinks, Windows, writable Linux stores) always fall
    /// through to live manifest inspection.
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    pub fn collect_warm_hit_hints(
        &self,
        target: &V2Target,
        pkg_dir: &Path,
        meta: WarmHitObservedMeta,
        hints: &lpm_store::v2::WarmLinkMetaHints,
        out: &mut WarmHitHintsBatch,
    ) {
        #[cfg(target_os = "linux")]
        {
            if !hints.no_lifecycle_scripts
                || !hints.readonly_files
                || !meta.pkg_json_readonly
                || target.target.patch_fingerprint.is_some()
                || target.target.materialization != Materialization::CasBacked
                || hints.package_json_ino.is_none()
                || hints.package_json_ino != meta.pkg_json_ino
                || hints.package_json_mtime_nanos.is_none()
                || hints.package_json_mtime_nanos != meta.pkg_json_mtime_nanos
            {
                return;
            }
            let Some(key) = self.key_map.get_for(target) else {
                return;
            };
            if hints.no_optional_peers {
                out.no_optional_peers.push(key.dir_name().to_owned());
            } else if let Some(names) = hints.optional_peer_names.as_ref() {
                out.optional_peer_names
                    .push((key.dir_name().to_owned(), names.clone()));
            }
            if reconcile::is_direct(&target.target) && hints.has_bin == Some(false) {
                out.no_bin.push(key.dir_name().to_owned());
            }
            if pkg_dir
                .join("binding.gyp")
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                out.scriptless_pkg_dirs.push(pkg_dir.to_path_buf());
            }
        }
    }

    /// Merges a worker-local [`WarmHitHintsBatch`] into this plan and store
    /// with at most one lock acquisition per map.
    pub fn apply_warm_hit_hints_batch(&self, batch: WarmHitHintsBatch, store: &Store) {
        if batch.is_empty() {
            return;
        }
        if !batch.no_optional_peers.is_empty() {
            self.observed_no_optional_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(batch.no_optional_peers);
        }
        if !batch.optional_peer_names.is_empty() {
            self.observed_optional_peer_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(batch.optional_peer_names);
        }
        if !batch.no_bin.is_empty() {
            self.observed_no_bin
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(batch.no_bin);
        }
        store.mark_verified_scriptless_pkg_dirs(batch.scriptless_pkg_dirs);
    }
}

/// Result handle for [`link_v2_finalize`] — separated from
/// [`LinkResult`] so the caller assembles the final result with its
/// own `linked` / `materialized` counts (which the per-package phase
/// owns).
pub struct LinkV2FinalizeResult {
    /// Number of `<project>/node_modules/<root>` symlinks written.
    pub symlinked: usize,
    /// Number of `<project>/node_modules/.bin/<cmd>` shims written.
    pub bin_count: usize,
    /// Whether `<project>/node_modules/<self_pkg_name>` was created.
    pub self_referenced: bool,
    /// Time spent reconciling stale root entries.
    pub reconcile_ms: u128,
    /// Time spent writing project root symlinks.
    pub root_symlinks_ms: u128,
    /// Time spent preparing compatibility links.
    pub compatibility_ms: u128,
    /// Time spent writing `.bin` shims.
    pub bin_shims_ms: u128,
}

/// Step 3 of the event-driven v2 link API.
///
/// Runs the post-fetch sequential project-side wiring:
/// 1. Project root symlinks (one per `root_link_names` per direct dep).
/// 2. `.bin/` shims — read each direct dep's `package.json` from the
///    materialized link entry, write per-command shims.
/// 3. Self-reference symlink at `<project>/node_modules/<self>` → project
///    root, when `self_package_name` is `Some`.
///
/// Must be called AFTER all [`link_v2_one`] calls for `plan` complete —
/// the bin-shim pass reads `package.json` from inside each link entry,
/// which only exists once `populate_link_entry` finishes.
pub fn link_v2_finalize(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
) -> Result<LinkV2FinalizeResult, LpmError> {
    link_v2_finalize_inner(project_dir, plan, store, self_package_name, false, true)
}

/// Variant of [`link_v2_finalize`] that lets recursive workspace installs
/// defer [`Store::flush_warm_link_index`] to a single flush once all members
/// complete instead of flushing concurrently on every member.
pub fn link_v2_finalize_with_flush(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
    flush_warm_index: bool,
) -> Result<LinkV2FinalizeResult, LpmError> {
    link_v2_finalize_inner(
        project_dir,
        plan,
        store,
        self_package_name,
        false,
        flush_warm_index,
    )
}

/// Refresh project copies and executables after patches mutate existing link entries.
/// The original plan preserves the resolved dependency and peer context.
pub fn refresh_links_after_package_mutation(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
) -> Result<usize, LpmError> {
    if plan.linker_mode == LinkerMode::Hoisted {
        return Ok(flat_hoist::refresh_flat_hoisted_bins(project_dir, plan, None)?.bin_linked);
    }
    let is_global = plan.virtual_store_mode == VirtualStoreMode::Global;
    let empty_compat = CompatibilityLinks::default();
    create_root_symlinks(
        project_dir,
        &plan.virtual_store_root,
        &plan.augmented_targets,
        store,
        &plan.key_map,
        &empty_compat,
        false,
        is_global,
    )?;
    if !plan.is_shared_workspace_store {
        plan.reconcile_own_hidden_fallback(&plan.augmented_targets, true, None, None, false)?;
    }
    let emitted_bins = create_bin_links_v2(
        project_dir,
        &plan.virtual_store_root,
        &plan.augmented_targets,
        store,
        &plan.key_map,
        &empty_compat,
        plan.hidden_node_path_for_bins().as_deref(),
        None,
        false,
    )?;
    if let Some(mut manifest) = ProjectOwnershipManifest::read_from(project_dir)
        && manifest.bin_shims.as_deref() != Some(emitted_bins.as_slice())
    {
        manifest.bin_shims = Some(emitted_bins.clone());
        manifest.write_atomic(project_dir)?;
    }
    Ok(emitted_bins.len())
}

/// Refresh hidden-fallback optional-peer links and `.bin` shims affected by
/// mutated link package directories. Returns `Ok(None)` when no direct package
/// was affected so callers keep the prior `.bin` count without re-scanning all
/// direct manifests.
pub fn refresh_links_after_mutated_packages(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    mutated_package_dirs: &HashSet<&Path>,
) -> Result<Option<usize>, LpmError> {
    if mutated_package_dirs.is_empty() {
        return Ok(None);
    }
    if plan.linker_mode == LinkerMode::Hoisted {
        return Ok(Some(
            flat_hoist::refresh_flat_hoisted_bins(project_dir, plan, None)?.bin_linked,
        ));
    }

    let links_root = plan.virtual_store_root.as_path();
    let canonical_links_root = links_root.canonicalize().ok();
    let mut mutated_canonical: HashSet<PathBuf> =
        HashSet::with_capacity(mutated_package_dirs.len());
    for path in mutated_package_dirs {
        if let Ok(canonical) = path.canonicalize() {
            mutated_canonical.insert(canonical);
        }
    }

    let mut any_target_mutated = false;
    let mut any_direct_mutated = false;
    let mut canonical_scratch = PathBuf::with_capacity(
        canonical_links_root
            .as_ref()
            .map_or(0, |root| root.as_os_str().len() + 96),
    );

    for v2t in &plan.augmented_targets {
        let Some(key) = plan.key_map.get_for(v2t) else {
            continue;
        };
        let package_dir = project_store::link_package_dir_in(links_root, key);
        let matched = mutated_package_dirs.contains(package_dir.as_path())
            || (!mutated_canonical.is_empty()
                && canonical_links_root.as_ref().is_some_and(|canonical_root| {
                    let Ok(rel) = package_dir.strip_prefix(links_root) else {
                        return false;
                    };
                    canonical_scratch.clear();
                    canonical_scratch.push(canonical_root);
                    canonical_scratch.push(rel);
                    mutated_canonical.contains(canonical_scratch.as_path())
                }));
        if matched {
            any_target_mutated = true;
            if reconcile::is_direct(&v2t.target) {
                any_direct_mutated = true;
                break;
            }
        }
    }

    if any_target_mutated
        && !plan.is_shared_workspace_store
        && !(plan.strict_hoist && plan.defer_store_pruning)
    {
        plan.reconcile_own_hidden_fallback(
            &plan.augmented_targets,
            !plan.defer_store_pruning,
            None,
            None,
            false,
        )?;
    }

    if any_direct_mutated {
        let empty_compat = CompatibilityLinks::default();
        let emitted_bins = create_bin_links_v2(
            project_dir,
            links_root,
            &plan.augmented_targets,
            store,
            &plan.key_map,
            &empty_compat,
            plan.hidden_node_path_for_bins().as_deref(),
            None,
            false,
        )?;
        if let Some(mut manifest) = ProjectOwnershipManifest::read_from(project_dir)
            && manifest.bin_shims.as_deref() != Some(emitted_bins.as_slice())
        {
            manifest.bin_shims = Some(emitted_bins.clone());
            manifest.write_atomic(project_dir)?;
        }
        Ok(Some(emitted_bins.len()))
    } else {
        Ok(None)
    }
}

fn link_v2_finalize_inner(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
    package_contents_may_have_changed: bool,
    flush_warm_index: bool,
) -> Result<LinkV2FinalizeResult, LpmError> {
    let _span = tracing::info_span!(
        "linker.finalize",
        target_count = plan.augmented_targets.len(),
    )
    .entered();
    let augmented_slice = &plan.augmented_targets[..];
    let stage_timer = std::time::Instant::now();
    if augmented_slice.is_empty()
        && self_package_name.is_none()
        && project_dir.join("node_modules").symlink_metadata().is_err()
    {
        cleanup_v1_state(project_dir)?;
        if flush_warm_index {
            store.flush_warm_link_index();
        }
        return Ok(LinkV2FinalizeResult {
            symlinked: 0,
            bin_count: 0,
            self_referenced: false,
            reconcile_ms: stage_timer.elapsed().as_millis(),
            root_symlinks_ms: 0,
            compatibility_ms: 0,
            bin_shims_ms: 0,
        });
    }
    let is_global = plan.virtual_store_mode == VirtualStoreMode::Global;
    let (_nm, finalize_fresh_nm) = ensure_node_modules_dir_with_status(project_dir)?;
    if is_global && !plan.virtual_store_root.exists() {
        lpm_common::global_fs::ensure_owner_only_dir(&plan.virtual_store_root).map_err(|e| {
            LpmError::Store(format!(
                "virtual-store linker: failed to create global links root at {}: {e}",
                plan.virtual_store_root.display()
            ))
        })?;
    }
    let ready_state = if is_global {
        None
    } else {
        Some(plan.ensure_store_ready(store)?)
    };
    let fresh_node_modules =
        finalize_fresh_nm || project_store::node_modules_has_only_virtual_store(project_dir);
    cleanup_v1_state(project_dir)?;
    if !fresh_node_modules {
        project_store::reconcile_project_node_modules_with_ownership(
            project_dir,
            augmented_slice,
            self_package_name,
        )?;
    }
    if !is_global {
        let created_fresh = ready_state.as_ref().is_some_and(|s| s.created_fresh);
        if !plan.is_shared_workspace_store && !plan.defer_store_pruning && !created_fresh {
            let active_keys: HashSet<&str> = augmented_slice
                .iter()
                .filter_map(|v2t| plan.key_map.get_for(v2t).map(|k| k.dir_name()))
                .collect();
            project_store::prune_stale_project_store_entries(
                &plan.virtual_store_root,
                &active_keys,
            )?;
        } else if !plan.is_shared_workspace_store && !created_fresh {
            project_store::sweep_stale_project_store_temp_entries(&plan.virtual_store_root);
        }
        // Flush consolidated `.store-index` for standalone/isolated stores (and
        // eagerly for shared workspace stores when scripts may run before the
        // workspace-level pre-commit reconcile).
        if !plan.is_shared_workspace_store
            || !(plan.defer_store_pruning && plan.defer_hidden_fallback)
        {
            plan.flush_pending_store_index()?;
        }
    }
    let reconcile_ms = stage_timer.elapsed().as_millis();

    let stage_timer = std::time::Instant::now();
    let observed_no_optional_peers = plan
        .observed_no_optional_peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let observed_ref =
        (!observed_no_optional_peers.is_empty()).then_some(&*observed_no_optional_peers);
    let observed_optional_peer_names = plan
        .observed_optional_peer_names
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let observed_opt_names_ref =
        (!observed_optional_peer_names.is_empty()).then_some(&*observed_optional_peer_names);
    let use_cached_manifest_hints = !package_contents_may_have_changed;
    let _hidden_fallback_count = if !plan.is_shared_workspace_store {
        if !is_global && plan.strict_hoist && plan.defer_store_pruning {
            0
        } else {
            let _s = tracing::info_span!("linker.finalize.hidden_fallback").entered();
            plan.reconcile_own_hidden_fallback(
                augmented_slice,
                !plan.defer_store_pruning,
                observed_ref,
                observed_opt_names_ref,
                use_cached_manifest_hints,
            )?
        }
    } else if !plan.strict_hoist {
        if plan.defer_store_pruning && plan.defer_hidden_fallback {
            // In recursive workspace installs where neither dependency
            // auto-build nor member lifecycle scripts run eagerly, defer
            // hidden-fallback creation to the single authoritative
            // `reconcile_shared_workspace_hidden_fallback` pass before commit.
            0
        } else {
            // Additively populate missing hidden-fallback links under the shared
            // store so dependency lifecycle scripts running before the final
            // workspace reconcile can resolve undeclared transitive packages.
            // Collect candidates and optional-peer exclusions BEFORE locking
            // so `SHARED_FALLBACK_LOCK` only serializes symlink emission.
            let entries = project_store::collect_hidden_fallback_entries(
                &plan.virtual_store_root,
                augmented_slice,
                &plan.key_map,
                observed_ref,
                observed_opt_names_ref,
                use_cached_manifest_hints,
            );
            static SHARED_FALLBACK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _guard = SHARED_FALLBACK_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            project_store::write_hidden_fallback_entries_for_store(
                &plan.virtual_store_root,
                &entries,
                false,
                false,
            )?
        }
    } else {
        0
    };
    drop(observed_optional_peer_names);
    drop(observed_no_optional_peers);
    let compatibility_ms = stage_timer.elapsed().as_millis();

    let empty_compat = CompatibilityLinks::default();
    let stage_timer = std::time::Instant::now();
    let symlinked = {
        let _s = tracing::info_span!("linker.finalize.root_symlinks").entered();
        create_root_symlinks(
            project_dir,
            &plan.virtual_store_root,
            augmented_slice,
            store,
            &plan.key_map,
            &empty_compat,
            fresh_node_modules,
            is_global,
        )?
    };
    let root_symlinks_ms = stage_timer.elapsed().as_millis();

    let stage_timer = std::time::Instant::now();
    let emitted_bins = {
        let _s = tracing::info_span!("linker.finalize.bin_shims").entered();
        let observed_no_bin = plan
            .observed_no_bin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observed_no_bin_ref = (!observed_no_bin.is_empty()).then_some(&*observed_no_bin);
        create_bin_links_v2(
            project_dir,
            &plan.virtual_store_root,
            augmented_slice,
            store,
            &plan.key_map,
            &empty_compat,
            plan.hidden_node_path_for_bins().as_deref(),
            observed_no_bin_ref,
            use_cached_manifest_hints,
        )?
    };
    let bin_count = emitted_bins.len();
    let bin_shims_ms = stage_timer.elapsed().as_millis();

    if flush_warm_index {
        store.flush_warm_link_index();
    }

    let self_is_declared = self_package_name.is_some_and(|self_name| {
        augmented_slice.iter().any(|v2t| {
            reconcile::root_link_names(&v2t.target)
                .iter()
                .any(|name| name == self_name)
        }) || crate::validation::manifest_declares_dependency(project_dir, self_name)
    });
    let _ = crate::validation::cleanup_stale_self_link(
        project_dir,
        self_package_name,
        self_is_declared,
    )?;

    project_store::sync_modules_yaml(
        project_dir,
        is_global.then_some(plan.virtual_store_root.as_path()),
    )?;
    project_store::write_project_ownership_manifest(
        project_dir,
        &plan.virtual_store_root,
        is_global.then(|| store.paths().store_version()),
        augmented_slice,
        &plan.key_map,
        plan.linker_mode,
        plan.strict_hoist,
        &emitted_bins,
    )?;

    if is_global && !plan.defer_store_pruning {
        project_store::settle_global_store_at_workspace_root(
            project_dir,
            &plan.virtual_store_root,
            plan.workspace_fallback_root.is_some(),
        );
    }

    // Remove flat hoisted metadata when converging back to a virtual-store layout.
    flat_hoist::remove_hoisted_v2_state(project_dir)?;

    if (is_global || plan.is_shared_workspace_store)
        && !plan.defer_store_pruning
        && !flat_hoist::workspace_members_reference_shared_store(
            project_dir,
            &project_store::project_virtual_store_root(project_dir),
        )
    {
        let _ = project_store::prune_orphaned_local_store_entries(
            project_dir,
            &plan.virtual_store_root,
        );
    }

    Ok(LinkV2FinalizeResult {
        symlinked,
        bin_count,
        self_referenced: false,
        reconcile_ms,
        root_symlinks_ms,
        compatibility_ms,
        bin_shims_ms,
    })
}

/// Make sure every target in the install set has its
/// `LinkTarget.peers` populated.
///
/// Trust order:
/// - If a target arrives with non-empty `peers`, the resolver
///   already supplied authoritative peer-context — leave it alone.
/// - Otherwise (lockfile fast-path, hand-built test fixtures,
///   migration-state installs), derive peers locally by reading the
///   target's `package.json` from `<store>/objects/<sri>/` and
///   intersecting `peerDependencies` against the install set's
///   resolved versions. A peer the package also lists as its own
///   dependency is left out, as the resolver leaves it out: that
///   dependency provides it, so other copies elsewhere in the install
///   don't make it ambiguous.
///
/// `peerDependenciesMeta.optional` controls log behavior on a
/// missing peer:
/// - Optional peer not in install set → silent skip (npm-compat).
/// - Required peer not in install set → debug-level trace pointing
///   at the upstream `check_unmet_peers` gap.
///
/// We do NOT close the peer set transitively here. The resolver's
/// per-package peer view already encodes the in-scope set for each
/// consumer; once the v2 linker creates a sibling symlink for each
/// peer, that peer's OWN link entry has its own peer siblings
/// materialized when its turn comes through the loop. Node's
/// symlink-walk-up from inside the consumer's link entry reaches
/// the consumer's siblings, and from inside the peer's package dir
/// (post-symlink-resolve) reaches the peer's own siblings. The
/// transitive closure is encoded in the per-target loop, not in
/// per-target peer edges.
fn ensure_peer_context(targets: &mut [V2Target], store: &Store) -> Result<(), LpmError> {
    // Build a name → version lookup so the fallback derivation can
    // intersect declared peers against the install set. Multi-source
    // same-name disambiguation flows through wrapper_id at the GraphKey
    // level.
    let mut by_name: HashMap<String, Vec<(String, Option<String>)>> =
        HashMap::with_capacity(targets.len());
    for v2t in targets.iter() {
        by_name
            .entry(v2t.target.name.clone())
            .or_default()
            .push((v2t.target.version.clone(), v2t.target.wrapper_id.clone()));
    }

    // Scratch `PathBuf` reused across per-package `package.json`
    // paths — the naïve `object_dir.join("package.json")` allocates
    // per iteration; sharing a single cleared+pushed buffer reuses
    // the underlying capacity.
    let mut pkg_json_path = PathBuf::with_capacity(256);
    for v2t in targets.iter_mut() {
        // Resolver-threaded peers are trusted; a linked workspace member
        // resolves its own peers from its own `node_modules`.
        if !v2t.target.peers.is_empty()
            || v2t.target.materialization == Materialization::LinkedDirectory
        {
            continue;
        }
        // Read once under the in-process object-move read lock so a concurrent
        // ext4 direct-rename adoption cannot move `objects/<sri>` out from under
        // us; treat I/O failure as "no peer deps".
        let content =
            match store
                .paths()
                .with_resolved_object_dir(&v2t.source_sri, |object_dir| {
                    pkg_json_path.clear();
                    pkg_json_path.push(object_dir);
                    pkg_json_path.push("package.json");
                    lpm_common::read_file_capped(
                        &pkg_json_path,
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    )
                })? {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(
                        "virtual-store linker: skipping peer derivation for {}@{}: {e}",
                        v2t.target.name,
                        v2t.target.version
                    );
                    continue;
                }
            };

        // Fast byte pre-scan to avoid serde_json parse (hundreds of
        // allocs) for packages that declare no peer deps — the
        // common case. The needle "peerDependencies" matches both
        // "peerDependencies" and "peerDependenciesMeta", so false
        // negatives are impossible.
        const PEER_KEY: &[u8] = b"peerDependencies";
        if !content.windows(PEER_KEY.len()).any(|w| w == PEER_KEY) {
            continue;
        }

        let (peer_deps, peer_deps_meta) =
            match lpm_workspace::parse_unshadowed_peer_dependencies(&content) {
                Ok(p) => p,
                Err(e) => {
                    tracing::debug!(
                        "virtual-store linker: failed to parse {} for peer derivation: {e}",
                        pkg_json_path.display()
                    );
                    continue;
                }
            };
        if peer_deps.is_empty() {
            continue;
        }
        let mut derived: Vec<lpm_common::PeerEdge> = Vec::new();
        for (peer_name, peer_range) in &peer_deps {
            let is_optional = peer_deps_meta
                .get(peer_name)
                .is_some_and(|meta| meta.optional);
            let target_name = npm_alias_target(peer_range).unwrap_or(peer_name);
            match by_name.get(target_name).map(Vec::as_slice) {
                Some([(version, wrapper_id)]) => derived.push(lpm_common::PeerEdge {
                    local_name: peer_name.clone(),
                    target_name: target_name.to_string(),
                    target_version: version.clone(),
                    target_wrapper_id: wrapper_id.clone(),
                    optional: is_optional,
                }),
                Some(candidates) => {
                    return Err(LpmError::Store(format!(
                        "virtual-store linker: cannot derive peer {peer_name:?} of {}@{} because {target_name:?} has {} candidate instances; exact peer targets are required",
                        v2t.target.name,
                        v2t.target.version,
                        candidates.len(),
                    )));
                }
                None if !is_optional => {
                    tracing::debug!(
                        "virtual-store linker: REQUIRED peer dep {peer_name} of {}@{} not in install set — \
                         resolver should have caught this in check_unmet_peers",
                        v2t.target.name,
                        v2t.target.version
                    );
                }
                None => {
                    // Optional peer not in install set — silent skip.
                }
            }
        }
        // Sorted for deterministic GraphKey hashing — must match the
        // sort applied by the resolver-threaded path.
        derived.sort_by(|a, b| a.local_name.cmp(&b.local_name));
        Arc::make_mut(&mut v2t.target).peers = derived;
    }
    Ok(())
}

struct ExactCoordinateCandidate {
    first: lpm_common::PackageInstanceId,
    count: usize,
}

fn ensure_exact_edge_targets(targets: &mut [V2Target]) -> Result<(), LpmError> {
    let mut candidates: HashMap<String, ExactCoordinateCandidate> =
        HashMap::with_capacity(targets.len());
    let mut instances = HashMap::with_capacity(targets.len());
    for target in targets.iter() {
        if instances
            .insert(target.instance_id, Arc::clone(&target.target))
            .is_some()
        {
            return Err(LpmError::Store(format!(
                "virtual-store linker: duplicate package instance {}",
                target.instance_id
            )));
        }
        candidates
            .entry(exact_coordinate_key(
                &target.target.name,
                &target.target.version,
                target.target.wrapper_id.as_deref(),
            ))
            .and_modify(|candidate| candidate.count += 1)
            .or_insert(ExactCoordinateCandidate {
                first: target.instance_id,
                count: 1,
            });
    }

    for target in targets.iter_mut() {
        validate_edge_target_slots(
            &target.target.dependencies,
            &target.target.peers,
            &target.dependency_targets,
            &target.peer_targets,
            &target.target.name,
            &target.target.version,
        )?;
        for dependency in &target.target.dependencies {
            ensure_exact_target(
                &mut target.dependency_targets,
                &dependency.local,
                &dependency.target_name,
                &dependency.target_version,
                dependency.target_wrapper_id.as_deref(),
                "dependency",
                &target.target.name,
                &target.target.version,
                &candidates,
                &instances,
            )?;
        }
        for peer in &target.target.peers {
            ensure_exact_target(
                &mut target.peer_targets,
                &peer.local_name,
                &peer.target_name,
                &peer.target_version,
                peer.target_wrapper_id.as_deref(),
                "peer",
                &target.target.name,
                &target.target.version,
                &candidates,
                &instances,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn ensure_exact_target(
    exact_targets: &mut HashMap<String, lpm_common::PackageInstanceId>,
    local: &str,
    target_name: &str,
    target_version: &str,
    target_wrapper_id: Option<&str>,
    edge_kind: &str,
    consumer_name: &str,
    consumer_version: &str,
    candidates: &HashMap<String, ExactCoordinateCandidate>,
    instances: &HashMap<lpm_common::PackageInstanceId, Arc<LinkTarget>>,
) -> Result<(), LpmError> {
    if let Some(instance_id) = exact_targets.get(local) {
        let exact = instances.get(instance_id).ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store linker: {edge_kind} {local:?} of {consumer_name}@{consumer_version} references missing package instance {instance_id}"
            ))
        })?;
        if exact.name != target_name
            || exact.version != target_version
            || exact.wrapper_id.as_deref() != target_wrapper_id
        {
            return Err(LpmError::Store(format!(
                "virtual-store linker: {edge_kind} {local:?} of {consumer_name}@{consumer_version} expects {target_name}@{target_version} wrapper_id={target_wrapper_id:?}, but package instance {instance_id} is {}@{} wrapper_id={:?}",
                exact.name, exact.version, exact.wrapper_id,
            )));
        }
        return Ok(());
    }

    let key = exact_coordinate_key(target_name, target_version, target_wrapper_id);
    match candidates.get(&key) {
        Some(candidate) if candidate.count == 1 => {
            exact_targets.insert(local.to_string(), candidate.first);
            Ok(())
        }
        Some(candidate) => Err(LpmError::Store(format!(
            "virtual-store linker: {edge_kind} {local:?} of {consumer_name}@{consumer_version} matches {} package instances; exact target identity is required",
            candidate.count,
        ))),
        None => Err(LpmError::Store(format!(
            "virtual-store linker: {edge_kind} {local:?} of {consumer_name}@{consumer_version} references missing target {target_name}@{target_version} wrapper_id={target_wrapper_id:?}"
        ))),
    }
}

fn validate_edge_target_slots(
    dependencies: &[LinkDependency],
    peers: &[lpm_common::PeerEdge],
    dependency_targets: &HashMap<String, lpm_common::PackageInstanceId>,
    peer_targets: &HashMap<String, lpm_common::PackageInstanceId>,
    consumer_name: &str,
    consumer_version: &str,
) -> Result<(), LpmError> {
    validate_unique_edge_slots(
        dependencies.iter().map(|edge| {
            (
                edge.local.as_str(),
                edge.target_name.as_str(),
                edge.target_version.as_str(),
                edge.target_wrapper_id.as_deref(),
            )
        }),
        "dependency",
        consumer_name,
        consumer_version,
    )?;
    validate_unique_edge_slots(
        peers.iter().map(|edge| {
            (
                edge.local_name.as_str(),
                edge.target_name.as_str(),
                edge.target_version.as_str(),
                edge.target_wrapper_id.as_deref(),
            )
        }),
        "peer",
        consumer_name,
        consumer_version,
    )?;

    let dependency_slots = dependencies
        .iter()
        .map(|edge| edge.local.as_str())
        .collect::<HashSet<_>>();
    if let Some(local) = dependency_targets
        .keys()
        .find(|local| !dependency_slots.contains(local.as_str()))
    {
        return Err(LpmError::Store(format!(
            "virtual-store linker: dependency target {local:?} of {consumer_name}@{consumer_version} has no matching dependency edge"
        )));
    }
    let peer_slots = peers
        .iter()
        .map(|edge| edge.local_name.as_str())
        .collect::<HashSet<_>>();
    if let Some(local) = peer_targets
        .keys()
        .find(|local| !peer_slots.contains(local.as_str()))
    {
        return Err(LpmError::Store(format!(
            "virtual-store linker: peer target {local:?} of {consumer_name}@{consumer_version} has no matching peer edge"
        )));
    }
    Ok(())
}

fn validate_unique_edge_slots<'a>(
    edges: impl Iterator<Item = (&'a str, &'a str, &'a str, Option<&'a str>)>,
    edge_kind: &str,
    consumer_name: &str,
    consumer_version: &str,
) -> Result<(), LpmError> {
    let mut slots: HashMap<&str, (&str, &str, Option<&str>)> = HashMap::new();
    for (local, target_name, target_version, target_wrapper_id) in edges {
        match slots.insert(local, (target_name, target_version, target_wrapper_id)) {
            Some(existing) if existing != (target_name, target_version, target_wrapper_id) => {
                return Err(LpmError::Store(format!(
                    "virtual-store linker: {edge_kind} {local:?} of {consumer_name}@{consumer_version} metadata disagrees between {}@{} wrapper_id={:?} and {target_name}@{target_version} wrapper_id={target_wrapper_id:?}",
                    existing.0, existing.1, existing.2,
                )));
            }
            Some(_) | None => {}
        }
    }
    Ok(())
}

fn exact_coordinate_key(name: &str, version: &str, wrapper_id: Option<&str>) -> String {
    let wrapper_id = wrapper_id.unwrap_or("");
    let mut key = String::with_capacity(name.len() + version.len() + wrapper_id.len() + 2);
    key.push_str(name);
    key.push('\0');
    key.push_str(version);
    key.push('\0');
    key.push_str(wrapper_id);
    key
}

fn npm_alias_target(raw: &str) -> Option<&str> {
    let body = raw.trim().strip_prefix("npm:")?;
    match body.rfind('@') {
        Some(0) | None => Some(body),
        Some(split) => Some(&body[..split]),
    }
}

/// Result handle for a single populated link entry — keeps the key
/// alongside `freshly_populated` so the caller doesn't have to
/// re-derive it for `materialized` reporting.
struct PopulatedEntry {
    key: Arc<GraphKey>,
    freshly_populated: bool,
    timings: lpm_store::v2::LinkEntryTimings,
}

fn collect_dep_links(v2t: &V2Target, key_map: &KeyMap) -> Result<Vec<DepLink>, LpmError> {
    // Dependency and peer edges preserve their local slots while resolving
    // targets through canonical package identities.
    let mut deps: Vec<DepLink> =
        Vec::with_capacity(v2t.target.dependencies.len() + v2t.target.peers.len());
    let mut dependency_targets_by_local: HashMap<&str, &GraphKey> =
        HashMap::with_capacity(v2t.target.dependencies.len());
    for dep in &v2t.target.dependencies {
        if !is_safe_root_link_name(&dep.local) {
            tracing::warn!(
                "virtual-store linker: skipping unsafe dependency local name {:?} for {}@{}",
                dep.local,
                v2t.target.name,
                v2t.target.version
            );
            continue;
        }
        let dep_key = key_map.get_for_dependency(v2t, dep).ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store linker: dep {}=>{}@{} of {}@{} has no resolved graph key",
                dep.local,
                dep.target_name,
                dep.graph_key_value(),
                v2t.target.name,
                v2t.target.version
            ))
        })?;
        if let Some(existing) = dependency_targets_by_local.get(dep.local.as_str()) {
            if *existing == dep_key.as_ref() {
                continue;
            }
            return Err(LpmError::Store(format!(
                "virtual-store linker: dependency slot {} of {}@{} resolves to conflicting graph keys {} and {}",
                dep.local,
                v2t.target.name,
                v2t.target.version,
                existing.dir_name(),
                dep_key.dir_name(),
            )));
        }
        dependency_targets_by_local.insert(dep.local.as_str(), dep_key.as_ref());
        deps.push(DepLink {
            local: dep.local.clone(),
            target: Arc::clone(dep_key),
        });
    }
    // Peer-edge siblings. Each resolved peer becomes a sibling
    // symlink in the consumer's link entry — without this, Node's
    // walk-up from the consumer's package dir never reaches the
    // peer (v2 link entries are absolute paths into the global
    // store, not the project tree).
    if !v2t.target.peers.is_empty() {
        let mut peer_extras = Vec::with_capacity(v2t.target.peers.len());
        for peer in &v2t.target.peers {
            if !is_safe_root_link_name(&peer.local_name) {
                tracing::warn!(
                    "virtual-store linker: skipping unsafe peer local name {:?} for {}@{}",
                    peer.local_name,
                    v2t.target.name,
                    v2t.target.version
                );
                continue;
            }
            if dependency_targets_by_local.contains_key(peer.local_name.as_str()) {
                continue;
            }
            let peer_key = key_map.get_peer(v2t, peer).ok_or_else(|| {
                LpmError::Store(format!(
                    "virtual-store linker: peer {}=>{}@{} wrapper_id={:?} of {}@{} has no unambiguous resolved graph key",
                    peer.local_name,
                    peer.target_name,
                    peer.target_version,
                    peer.target_wrapper_id,
                    v2t.target.name,
                    v2t.target.version,
                ))
            })?;
            peer_extras.push(DepLink {
                local: peer.local_name.clone(),
                target: Arc::clone(peer_key),
            });
        }
        deps.extend(peer_extras);
    }
    Ok(deps)
}

fn populate_global_link_entry(
    v2t: &V2Target,
    store: &Store,
    key_map: &KeyMap,
    meta_platform: &Arc<LinkMetaPlatform>,
    post_stage: Option<PostStageHook<'_>>,
    force_restage: bool,
) -> Result<PopulatedEntry, LpmError> {
    let key = key_map.get_for(v2t).cloned().ok_or_else(|| {
        LpmError::Store(format!(
            "virtual-store linker: missing graph key for {}@{} (key map pre-pass failed)",
            v2t.target.name, v2t.target.version
        ))
    })?;

    if v2t.target.materialization == Materialization::LinkedDirectory {
        let entry = store.populate_linked_directory_entry(LinkedDirectoryEntryRequest {
            graph_key: key.clone(),
            source_sri: v2t.source_sri.clone(),
            directory: v2t.target.store_path.clone(),
            platform: Arc::clone(meta_platform),
        })?;
        return Ok(PopulatedEntry {
            key,
            freshly_populated: entry.freshly_populated,
            timings: entry.timings,
        });
    }

    debug_assert!(
        !force_restage || post_stage.is_some(),
        "an entry is restaged to run a hook on it"
    );
    let object_dir = store.paths().object_dir(&v2t.source_sri)?;
    let deps = collect_dep_links(v2t, key_map)?;

    let request = LinkEntryRequest {
        graph_key: key.clone(),
        source_sri: v2t.source_sri.clone(),
        object_dir,
        deps,
        platform: Arc::clone(meta_platform),
    };
    let entry = match (
        force_restage,
        v2t.fresh_object.as_ref(),
        v2t.verified_object_integrity.as_ref(),
        post_stage,
    ) {
        (true, _, _, Some(hook)) => store.repopulate_link_entry_with_post_stage(request, hook)?,
        (false, Some(object), _, Some(hook)) => {
            store.populate_link_entry_with_fresh_object_and_post_stage(request, object, hook)?
        }
        (_, Some(object), _, None) => {
            store.populate_link_entry_with_fresh_object(request, object)?
        }
        (false, None, Some(digest), Some(hook)) => {
            store.populate_link_entry_with_verified_object_and_post_stage(request, digest, hook)?
        }
        (_, None, Some(digest), None) => {
            store.populate_link_entry_with_verified_object(request, digest)?
        }
        (false, None, None, Some(hook)) => {
            store.populate_link_entry_with_post_stage(request, hook)?
        }
        (_, None, None, None) => store.populate_link_entry(request)?,
    };
    Ok(PopulatedEntry {
        key,
        freshly_populated: entry.freshly_populated,
        timings: entry.timings,
    })
}

fn existing_link_entry_packages(
    plan: &LinkPlanV2,
    _store: &Store,
) -> Result<Vec<MaterializedPackage>, LpmError> {
    let links_root = plan.virtual_store_root.as_path();
    ensure_real_dir(links_root, "project-local virtual store root")?;
    let open_links_root = lpm_common::OpenRealDir::open_ambient(links_root).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to open links root at {}: {e}",
            links_root.display()
        ))
    })?;

    let mut materialized = Vec::with_capacity(plan.augmented_targets.len());
    for v2t in &plan.augmented_targets {
        let key = plan.key_map.get_for(v2t).ok_or_else(|| {
            LpmError::Store(format!(
                "project-local virtual store: missing graph key for {}@{} during existing-link validation",
                v2t.target.name, v2t.target.version
            ))
        })?;
        let package_dir = project_store::link_package_dir_in(links_root, key);
        if v2t.target.materialization == Materialization::LinkedDirectory {
            ensure_existing_linked_directory(&package_dir, &v2t.target)?;
        } else {
            ensure_existing_link_package_dir(
                &open_links_root,
                links_root,
                &package_dir,
                &v2t.target.name,
                &v2t.target.version,
            )?;
        }
        materialized.push(MaterializedPackage {
            instance_id: Some(v2t.instance_id),
            name: v2t.target.name.clone(),
            version: v2t.target.version.clone(),
            analysis_source: None,
            destination: package_dir,
        });
    }
    Ok(materialized)
}

fn ensure_existing_linked_directory(
    package_dir: &Path,
    target: &LinkTarget,
) -> Result<(), LpmError> {
    match std::fs::read_link(package_dir) {
        Ok(linked)
            if lpm_common::link_targets_equivalent(&linked, package_dir, &target.store_path) =>
        {
            Ok(())
        }
        Ok(linked) => Err(LpmError::Store(format!(
            "virtual-store linker: link entry for {}@{} at {} points at {} rather than {}",
            target.name,
            target.version,
            package_dir.display(),
            linked.display(),
            target.store_path.display()
        ))),
        Err(error) => Err(LpmError::Store(format!(
            "virtual-store linker: required link entry for {}@{} is missing at {}: {error}",
            target.name,
            target.version,
            package_dir.display()
        ))),
    }
}

fn ensure_existing_link_package_dir(
    open_links_root: &lpm_common::OpenRealDir,
    links_root: &Path,
    package_dir: &Path,
    name: &str,
    version: &str,
) -> Result<(), LpmError> {
    let relative = package_dir.strip_prefix(links_root).map_err(|_| {
        LpmError::Store(format!(
            "virtual-store linker: refusing existing link entry for {name}@{version} because {} resolves outside {}",
            package_dir.display(),
            links_root.display()
        ))
    })?;
    match open_links_root.verify_descendant_dir_and_regular_file(
        links_root,
        relative,
        "package.json",
    ) {
        Ok(()) => Ok(()),
        Err(lpm_common::DescendantVerifyError::UnsafeOrLink(path)) => {
            Err(LpmError::Store(format!(
                "virtual-store linker: refusing existing link entry for {name}@{version} because {} is a symlink or unsafe component under {}",
                path.display(),
                links_root.display()
            )))
        }
        Err(lpm_common::DescendantVerifyError::NotDirectory(path)) => {
            Err(LpmError::Store(format!(
                "virtual-store linker: refusing existing link package at {} (not a directory)",
                path.display()
            )))
        }
        Err(lpm_common::DescendantVerifyError::NotRegularFile(path)) => {
            Err(LpmError::Store(format!(
                "virtual-store linker: refusing existing link entry for {name}@{version} with non-file package.json at {}",
                path.display()
            )))
        }
        Err(lpm_common::DescendantVerifyError::Io { path, source }) => {
            Err(LpmError::Store(format!(
                "virtual-store linker: required link entry for {name}@{version} is missing at {}: {source}",
                path.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests;
