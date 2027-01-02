//! How a project's ownership manifest names the machine-global virtual store.

use crate::StoreVersion;

/// Prefix of a manifest's `virtual_store_rel` when the project links into
/// `<LPM_HOME>/store/v2/links/` or `v3/links/` instead of a folder of its own.
pub const GLOBAL_VIRTUAL_STORE_REL_PREFIX: &str = "global:";

/// The `virtual_store_rel` of the global store at `version`, such as
/// `"global:v2"`.
pub fn global_virtual_store_rel_tag(version: StoreVersion) -> String {
    format!("{GLOBAL_VIRTUAL_STORE_REL_PREFIX}{version}")
}

/// The store version a `virtual_store_rel` names, or `None` when it is a path.
pub fn parse_global_virtual_store_rel_tag(rel: &str) -> Option<StoreVersion> {
    match rel.strip_prefix(GLOBAL_VIRTUAL_STORE_REL_PREFIX)? {
        "v2" => Some(StoreVersion::V2),
        "v3" => Some(StoreVersion::V3),
        _ => None,
    }
}
