//! `node_modules` layout manager for LPM.
//!
//! LPM supports three honest linker modes:
//! - [`LinkerMode::Linked`] (default): virtual store with hidden transitive fallback
//! - [`LinkerMode::Isolated`]: virtual store with strict isolation (`strict_hoist = true`)
//! - [`LinkerMode::Hoisted`]: flat npm-v3 physical `node_modules` tree backed by the v2 CAS store
//!
//! The [`link_packages`] and [`link_packages_hoisted`] exports are the v1
//! implementations retained for `LPM_STORE_VERSION=v1` rollback.

pub mod layout;
mod materialize;
mod platform;
mod types;
mod v1_hoisted;
mod v1_isolated;
pub mod v2;
mod validation;

pub use layout::{InstallHealth, LayoutPaths, LinkerLayout};
pub use platform::{
    detach_package_hardlinks, detach_package_hardlinks_if_needed,
    upgrade_package_to_independent_copies,
};
pub use types::{
    FinalizeResult, LinkDependency, LinkResult, LinkTarget, LinkerMode, Materialization,
    MaterializedPackage, OnePackageResult, VirtualStoreMode,
};
pub use v1_hoisted::link_packages_hoisted;
pub use v1_isolated::{
    cleanup_stale_entries, create_bin_links, link_finalize, link_one_package, link_packages,
    link_workspace_member,
};
pub use v2::project_store::{SharedStorePublishEpochGuard, enter_shared_store_publish_epoch};
pub use validation::{
    cleanup_stale_self_link, ensure_project_node_modules, is_safe_node_modules_entry_name,
    is_valid_hoisted_rel_path, validate_bin_name, validate_project_node_modules,
};

/// What a project's command shims look like, recorded with each install so
/// that a project linked by a release that wrote them differently counts as
/// stale and is linked again: on Windows, `.cmd` shims that name their
/// targets from `%dp0%`, append hidden fallback `NODE_PATH` when needed, and
/// end their batch file before Node starts for zero-dependency shims; on Unix,
/// format `"2"` appends the shared hidden fallback folder to `NODE_PATH` in
/// workspace-member wrappers.
pub const BIN_SHIM_FORMAT: &str = if cfg!(windows) {
    "cmd-dp0-goto-node-path-v2"
} else {
    "2"
};

/// Clone a complete directory tree with one copy-on-write filesystem operation when supported.
/// Returns `false` when the platform or filesystem cannot provide that operation.
#[inline]
pub fn clone_directory_tree_cow(src: &std::path::Path, dst: &std::path::Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        materialize::try_clonefile(src, dst)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src, dst);
        false
    }
}

#[cfg(test)]
mod tests;
