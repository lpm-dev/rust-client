//! Project-local virtual store (`<project>/node_modules/.lpm/`), hidden
//! private fallback (`<project>/node_modules/.lpm/node_modules/`), and
//! atomic ownership manifest (`<project>/node_modules/.lpm/.manifest.json`).
//!
//! Every symlink inside `<project>/node_modules/` is 100% relative and stays
//! inside `<project>/node_modules/`, making installs natively compatible with
//! Next.js 16 Turbopack and portable Docker standalone builds while keeping
//! `~/.lpm/store/v2/objects/<sri>/` as the shared immutable content store.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lpm_common::LpmError;
use lpm_common::symlink::{
    create_dir_symlink_or_junction, is_symlink_or_junction, remove_path_entry,
};
use lpm_store::v2::{
    DepLink, GraphKey, LinkEntryTimings, LinkMeta, LinkMetaDep, LinkMetaPlatform, Store,
};
use serde::{Deserialize, Serialize};

use super::keymap::KeyMap;
use super::reconcile::{
    ensure_real_dir, remove_abandoned_temporary, remove_node_modules_entry, root_link_names,
};
use super::{PopulatedEntry, PostStageHook, V2Target};
use crate::validation::is_safe_node_modules_entry_name as is_safe_root_link_name;
use crate::{LinkerMode, Materialization};

/// Directory under `<project>/node_modules/` holding the project-local virtual store.
pub const PROJECT_VIRTUAL_STORE_DIR: &str = ".lpm";
/// Atomic ownership manifest inside `<project>/node_modules/.lpm/`.
pub const PROJECT_MANIFEST_FILENAME: &str = ".manifest.json";
/// Hidden private fallback directory inside `<project>/node_modules/.lpm/`.
pub const PROJECT_HIDDEN_NODE_MODULES: &str = "node_modules";

const PROJECT_MANIFEST_SCHEMA_VERSION: u32 = 1;
const PROJECT_MANIFEST_LAYOUT: &str = "project-local-v2";
const PROJECT_MANIFEST_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Foreign package manager markers inside `<project>/node_modules/`.
const FOREIGN_MANAGER_MARKERS: &[&str] = &[
    ".package-lock.json",
    ".pnpm",
    ".modules.yaml",
    ".yarn-integrity",
    ".yarn-state.yml",
    ".bun",
];

/// Internal store markers stripped from materialized package roots.
const STORE_INTERNAL_MARKERS: &[&str] = &[
    ".integrity",
    ".lpm-local-source",
    ".lpm-security.json",
    ".lpm-tree-snapshot.json",
    ".lpm-object-integrity",
];

/// Packages that commonly receive generated output inside their directory.
const GENERATED_INTO_PACKAGES: &[&str] = &[
    "@prisma/client",
    "prisma",
    ".prisma",
    "@prisma/engines",
    "graphql",
];

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// `<project>/node_modules/.lpm`
#[inline]
pub fn project_virtual_store_root(project_dir: &Path) -> PathBuf {
    project_dir
        .join("node_modules")
        .join(PROJECT_VIRTUAL_STORE_DIR)
}

/// `<project>/node_modules/.lpm/.manifest.json`
#[inline]
pub fn project_manifest_path(project_dir: &Path) -> PathBuf {
    project_virtual_store_root(project_dir).join(PROJECT_MANIFEST_FILENAME)
}

/// `<project>/node_modules/.lpm/node_modules`
#[inline]
pub fn project_hidden_node_modules_dir(project_dir: &Path) -> PathBuf {
    project_virtual_store_root(project_dir).join(PROJECT_HIDDEN_NODE_MODULES)
}

/// Resolve the owning virtual store root (`<root>/node_modules/.lpm`) for `project_dir`.
///
/// Owned workspace members share `<workspace_root>/node_modules/.lpm` so
/// monorepos materialize each graph key once and preserve module singletons
/// (`@prisma/client`, `react`, etc.) via 100% relative symlinks staying inside
/// the workspace root. Standalone and undeclared nested projects use their own
/// `<project_dir>/node_modules/.lpm`.
pub fn resolve_virtual_store_root(project_dir: &Path) -> (PathBuf, bool) {
    if let Ok(Some(location)) = lpm_workspace::find_workspace_location(project_dir)
        && location.undeclared_project.is_none()
    {
        // Keep `virtual_store_root` in `project_dir`'s lexical spelling so
        // `pathdiff::diff_paths` never mixes `/var` and `/private/var` on macOS.
        let root_in_proj_spelling = match (
            project_dir.canonicalize().ok(),
            location.root.canonicalize().ok(),
        ) {
            (Some(cp), Some(cr)) => {
                if let Ok(rel) = cp.strip_prefix(&cr) {
                    let mut p = project_dir.to_path_buf();
                    for _ in 0..rel.components().count() {
                        p.pop();
                    }
                    p
                } else {
                    location.root
                }
            }
            _ => location.root,
        };
        let shared_root = root_in_proj_spelling
            .join("node_modules")
            .join(PROJECT_VIRTUAL_STORE_DIR);
        // Share `<workspace_root>/node_modules/.lpm` only when the workspace root
        // already hosts a virtual store (e.g. initialized by a root-inclusive
        // recursive install). Member-only / filtered installs on a workspace with
        // no root `node_modules/.lpm` keep their own `<member>/node_modules/.lpm`
        // so they never create an unwanted `node_modules/` at the workspace root.
        if shared_root.is_dir() {
            return (shared_root, true);
        }
    }
    (project_virtual_store_root(project_dir), false)
}

/// `<virtual_store_root>/<key>`
#[inline]
pub fn link_dir_in(virtual_store_root: &Path, key: &GraphKey) -> PathBuf {
    virtual_store_root.join(key.dir_name())
}

/// `<virtual_store_root>/<key>/node_modules/<pkg>`
#[inline]
pub fn link_package_dir_in(virtual_store_root: &Path, key: &GraphKey) -> PathBuf {
    link_dir_in(virtual_store_root, key)
        .join("node_modules")
        .join(key.name())
}

/// `<project>/node_modules/.lpm/<key>`
#[inline]
pub fn project_link_dir(project_dir: &Path, key: &GraphKey) -> PathBuf {
    let (store_root, _) = resolve_virtual_store_root(project_dir);
    link_dir_in(&store_root, key)
}

/// `<project>/node_modules/.lpm/<key>/node_modules/<pkg>`
#[inline]
pub fn project_link_package_dir(project_dir: &Path, key: &GraphKey) -> PathBuf {
    let (store_root, _) = resolve_virtual_store_root(project_dir);
    link_package_dir_in(&store_root, key)
}

/// Relative symlink target for `<project>/node_modules/<root_name>` pointing to
/// `<virtual_store_root>/<key>/node_modules/<target_name>`.
pub(super) fn relative_root_link_target(
    project_dir: &Path,
    virtual_store_root: &Path,
    root_name: &str,
    key: &GraphKey,
) -> PathBuf {
    let nm = project_dir.join("node_modules");
    let link_parent = if let Some((scope, _)) = root_name.split_once('/') {
        nm.join(scope)
    } else {
        nm
    };
    let abs_target = link_package_dir_in(virtual_store_root, key);
    if let Some(rel) = pathdiff::diff_paths(&abs_target, &link_parent) {
        return rel;
    }
    let mut path = PathBuf::new();
    if root_name.contains('/') {
        path.push("..");
    }
    path.push(PROJECT_VIRTUAL_STORE_DIR);
    path.push(key.dir_name());
    path.push("node_modules");
    path.push(key.name());
    path
}

/// Relative symlink target for `<key>/node_modules/<dep_local>`.
/// - unscoped `dep_local` -> `../../<dep_key>/node_modules/<dep_name>`
/// - scoped `@scope/dep` -> `../../../<dep_key>/node_modules/<dep_name>`
fn relative_internal_dep_target(dep_local: &str, dep_key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    path.push("..");
    path.push("..");
    if dep_local.contains('/') {
        path.push("..");
    }
    path.push(dep_key.dir_name());
    path.push("node_modules");
    path.push(dep_key.name());
    path
}

/// Relative symlink target for nested same-name dep inside `<key>/node_modules/<pkg>/node_modules/<dep_local>`.
fn relative_nested_dep_target(pkg_name: &str, dep_local: &str, dep_key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    // From `<key>/node_modules/<pkg>/node_modules[/<dep_scope>]` back to `.lpm/`:
    // `<key>` (1) + `node_modules` (1) + `<pkg>` (1 or 2) + `node_modules` (1) + `<dep_scope>` (0 or 1)
    let depth = 3 + usize::from(pkg_name.contains('/')) + 1 + usize::from(dep_local.contains('/'));
    for _ in 0..depth {
        path.push("..");
    }
    path.push(dep_key.dir_name());
    path.push("node_modules");
    path.push(dep_key.name());
    path
}

/// Relative symlink target for `<project>/node_modules/.lpm/node_modules/<pkg>`.
/// - unscoped `pkg` -> `../<key>/node_modules/<pkg>`
/// - scoped `@scope/pkg` -> `../../<key>/node_modules/@scope/<pkg>`
fn relative_hidden_fallback_target(pkg_name: &str, key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    path.push("..");
    if pkg_name.contains('/') {
        path.push("..");
    }
    path.push(key.dir_name());
    path.push("node_modules");
    path.push(key.name());
    path
}

/// Atomic ownership manifest stored at `<project>/node_modules/.lpm/.manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectOwnershipManifest {
    pub schema_version: u32,
    pub layout: String,
    pub linker_mode: String,
    pub strict_hoist: bool,
    /// Relative path from `<project>/node_modules/.lpm` to the owning virtual
    /// store root (`"."` for standalone projects, e.g. `"../../../node_modules/.lpm"`
    /// for a workspace member).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_store_rel: Option<String>,
    pub root_entries: BTreeSet<String>,
    pub store_keys: BTreeSet<String>,
}

impl ProjectOwnershipManifest {
    pub fn read_from(project_dir: &Path) -> Option<Self> {
        let path = project_manifest_path(project_dir);
        let content =
            lpm_common::read_text_file_capped_nofollow(&path, PROJECT_MANIFEST_MAX_BYTES).ok()?;
        let parsed: Self = serde_json::from_str(&content).ok()?;
        (parsed.schema_version == PROJECT_MANIFEST_SCHEMA_VERSION
            && parsed.layout == PROJECT_MANIFEST_LAYOUT)
            .then_some(parsed)
    }

    pub fn write_atomic(&self, project_dir: &Path) -> Result<(), LpmError> {
        let store_root = project_virtual_store_root(project_dir);
        std::fs::create_dir_all(&store_root).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create {}: {e}",
                store_root.display()
            ))
        })?;
        let path = project_manifest_path(project_dir);
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to serialize ownership manifest: {e}"
            ))
        })?;
        lpm_common::write_file_atomic(&path, bytes).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to write {}: {e}",
                path.display()
            ))
        })
    }
}

/// Detect whether `<project>/node_modules/` carries a foreign package manager's
/// marker file (npm, pnpm, yarn, or bun) and lacks an LPM ownership manifest.
pub fn detect_foreign_package_manager(project_dir: &Path) -> Option<&'static str> {
    if project_manifest_path(project_dir).is_file() {
        return None;
    }
    let nm = project_dir.join("node_modules");
    FOREIGN_MANAGER_MARKERS
        .iter()
        .copied()
        .find(|marker| nm.join(marker).symlink_metadata().is_ok())
}

/// Fast warm-hit check for an already-materialized project-local link entry.
pub(super) fn try_warm_project_link_hit(
    virtual_store_root: &Path,
    v2t: &V2Target,
    store: &Store,
    key_map: &KeyMap,
) -> Result<Option<PathBuf>, LpmError> {
    if store.force_reverify()
        || v2t.target.materialization != Materialization::CasBacked
        || v2t.target.patch_fingerprint.is_some()
    {
        return Ok(None);
    }
    let Some(key) = key_map.get_for(v2t) else {
        return Ok(None);
    };
    let link_dir = link_dir_in(virtual_store_root, key);
    let pkg_dir = link_package_dir_in(virtual_store_root, key);
    if !link_dir.is_dir() || !pkg_dir.join("package.json").is_file() {
        return Ok(None);
    }
    let Ok(meta) = LinkMeta::read_from(&link_dir) else {
        return Ok(None);
    };
    if meta.graph_key_digest_hex != key.digest_hex()
        || meta.source_sri != v2t.source_sri
        || meta.name != v2t.target.name
        || meta.version != v2t.target.version
    {
        return Ok(None);
    }
    let deps = super::collect_dep_links(v2t, key_map)?;
    if !link_meta_deps_match(&meta.deps, &deps) {
        return Ok(None);
    }
    Ok(Some(pkg_dir))
}

fn link_meta_deps_match(existing: &[LinkMetaDep], expected: &[DepLink]) -> bool {
    if existing.len() != expected.len() {
        return false;
    }
    let mut existing_pairs: Vec<(String, String)> = existing
        .iter()
        .map(|d| (d.local.clone(), d.target_graph_key.clone()))
        .collect();
    let mut expected_pairs: Vec<(String, String)> = expected
        .iter()
        .map(|d| (d.local.clone(), d.target.digest_hex()))
        .collect();
    existing_pairs.sort_unstable();
    expected_pairs.sort_unstable();
    existing_pairs == expected_pairs
}

/// Materialize one package into `<virtual_store_root>/<key>/`.
pub(super) fn populate_project_link_entry(
    virtual_store_root: &Path,
    v2t: &V2Target,
    store: &Store,
    key_map: &KeyMap,
    meta_platform: &Arc<LinkMetaPlatform>,
    post_stage: Option<PostStageHook<'_>>,
    force_restage: bool,
) -> Result<PopulatedEntry, LpmError> {
    let key = key_map.get_for(v2t).cloned().ok_or_else(|| {
        LpmError::Store(format!(
            "project-local virtual store: missing graph key for {}@{}",
            v2t.target.name, v2t.target.version
        ))
    })?;
    let effective_force = force_restage || store.force_reverify();
    let store_root = virtual_store_root;
    std::fs::create_dir_all(store_root).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to create {}: {e}",
            store_root.display()
        ))
    })?;

    let final_dir = link_dir_in(store_root, &key);
    let deps = super::collect_dep_links(v2t, key_map)?;

    // Enforce `#10` deep verification on `--offline --force` before restaging.
    if store.force_reverify()
        && v2t.fresh_object.is_none()
        && v2t.target.materialization == Materialization::CasBacked
    {
        store.verify_object_for_force_reverify(&v2t.source_sri)?;
    }

    // Fast reuse when the project-local entry is already present and matches.
    if !effective_force && is_project_link_entry_reusable(&final_dir, &key, v2t, &deps, store) {
        return Ok(PopulatedEntry {
            key,
            freshly_populated: false,
            timings: LinkEntryTimings::default(),
        });
    }

    // Stage into a unique sibling temp dir inside `<project>/node_modules/.lpm/`.
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_name = format!(
        ".tmp-stage-{}-{}-{seq}",
        std::process::id(),
        &key.digest_hex()[..12]
    );
    let staging_dir = store_root.join(staging_name);
    struct StagingCleanup(PathBuf);
    impl Drop for StagingCleanup {
        fn drop(&mut self) {
            if self.0.symlink_metadata().is_ok() {
                let _ = remove_path_entry(&self.0);
            }
        }
    }
    let staging_cleanup = StagingCleanup(staging_dir.clone());
    let staging_nm = staging_dir.join("node_modules");
    std::fs::create_dir_all(&staging_nm).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to create staging dir {}: {e}",
            staging_nm.display()
        ))
    })?;

    let staging_pkg_dir = staging_nm.join(&v2t.target.name);
    if let Some(parent) = staging_pkg_dir.parent()
        && parent != staging_nm
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create scope dir {}: {e}",
                parent.display()
            ))
        })?;
    }

    let post_stage_used = if v2t.target.materialization == Materialization::LinkedDirectory {
        create_dir_symlink_or_junction(&v2t.target.store_path, &staging_pkg_dir).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to link directory {} -> {}: {e}",
                staging_pkg_dir.display(),
                v2t.target.store_path.display()
            ))
        })?;
        false
    } else {
        let source_dir = resolve_package_source_dir(store, v2t)?;
        let must_copy = should_copy_instead_of_hardlink(v2t, &source_dir, post_stage.is_some());
        if must_copy {
            crate::materialize::copy_dir_recursive(&source_dir, &staging_pkg_dir, false)?;
        } else {
            crate::materialize::link_dir_recursive(&source_dir, &staging_pkg_dir)?;
        }
        strip_internal_store_markers(&staging_pkg_dir);

        let post_stage_used = post_stage.is_some();
        if let Some(hook) = post_stage {
            // Ensure patched packages never mutate hardlinked store inodes.
            #[cfg(target_os = "linux")]
            crate::platform::detach_package_hardlinks(&staging_pkg_dir)?;
            let _ = hook(&staging_pkg_dir, &source_dir)?;
        }
        post_stage_used
    };

    // Create internal relative dep and peer symlinks inside `staging/node_modules/`.
    create_internal_dep_symlinks(
        &staging_nm,
        &staging_pkg_dir,
        &v2t.target.name,
        &deps,
        store_root,
    )?;

    // Write `LinkMeta` sidecar so `BuildCacheScratch`, `read_v2_graph_key_digest`,
    // and warm incremental installs recognize the entry.
    let meta_deps: Vec<LinkMetaDep> = deps
        .iter()
        .map(|dep| LinkMetaDep {
            local: dep.local.clone(),
            target_graph_key: dep.target.digest_hex(),
            target_name: dep.target.name().to_string(),
            target_version: dep.target.version().to_string(),
        })
        .collect();
    let object_path = if v2t.target.materialization == Materialization::LinkedDirectory {
        store
            .paths()
            .relative_object_path(&v2t.source_sri)
            .unwrap_or_else(|_| v2t.target.store_path.to_string_lossy().into_owned())
    } else {
        store
            .paths()
            .relative_object_path(&v2t.source_sri)
            .unwrap_or_default()
    };
    let mut meta = LinkMeta::new(
        &key,
        &v2t.source_sri,
        object_path,
        meta_deps,
        Arc::clone(meta_platform),
    );
    meta.linked_directory = v2t.target.materialization == Materialization::LinkedDirectory;
    meta.write_to_unpublished(&staging_dir)?;
    if post_stage_used {
        store.record_patched_link_snapshot(&staging_dir, &staging_pkg_dir, &v2t.source_sri)?;
    }

    // Atomically move `staging_dir` -> `final_dir` (swapping aside an existing dir
    // on forced restage, post-stage patches, live directory sources, or whenever
    // the existing entry is incomplete/corrupt).
    publish_project_link_dir(
        &staging_dir,
        &final_dir,
        store_root,
        seq,
        effective_force
            || post_stage_used
            || v2t.target.materialization == Materialization::DirectorySource,
        &key,
        v2t,
        &deps,
        store,
    )?;
    std::mem::forget(staging_cleanup);

    Ok(PopulatedEntry {
        key,
        freshly_populated: true,
        timings: LinkEntryTimings::default(),
    })
}

fn is_project_link_entry_reusable(
    final_dir: &Path,
    key: &GraphKey,
    v2t: &V2Target,
    deps: &[DepLink],
    store: &Store,
) -> bool {
    if v2t.target.materialization == Materialization::DirectorySource {
        // Local folder & injected workspace copies may change bytes without
        // changing their graph key; always re-materialize fresh files.
        return false;
    }
    if !final_dir.is_dir() {
        return false;
    }
    let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
    if v2t.target.materialization == Materialization::LinkedDirectory {
        if let Ok(existing_target) = std::fs::read_link(&pkg_dir) {
            if !lpm_common::link_targets_equivalent(
                &existing_target,
                &pkg_dir,
                &v2t.target.store_path,
            ) {
                return false;
            }
        } else {
            return false;
        }
    } else if !pkg_dir.join("package.json").is_file() {
        return false;
    }
    let Ok(meta) = LinkMeta::read_from(final_dir) else {
        return false;
    };
    if meta.graph_key_digest_hex != key.digest_hex()
        || meta.source_sri != v2t.source_sri
        || meta.name != v2t.target.name
        || meta.version != v2t.target.version
        || !link_meta_deps_match(&meta.deps, deps)
    {
        return false;
    }
    if v2t.target.patch_fingerprint.is_some() {
        return store.verify_patched_link_snapshot(final_dir, &pkg_dir, &v2t.source_sri);
    }
    true
}

fn resolve_package_source_dir(store: &Store, v2t: &V2Target) -> Result<PathBuf, LpmError> {
    if let Some(fresh) = v2t.fresh_object.as_ref()
        && fresh.path().is_dir()
    {
        return Ok(fresh.path().to_path_buf());
    }
    if let Ok(resolved) = store.resolved_object_dir(&v2t.source_sri)
        && resolved.is_dir()
    {
        return Ok(resolved);
    }
    let object_dir = store.paths().object_dir(&v2t.source_sri)?;
    if object_dir.is_dir() {
        return Ok(object_dir);
    }
    if v2t.target.store_path.is_dir() {
        return Ok(v2t.target.store_path.clone());
    }
    Err(LpmError::Store(format!(
        "project-local virtual store: missing extracted store object for {}@{} ({})",
        v2t.target.name, v2t.target.version, v2t.source_sri
    )))
}

fn should_copy_instead_of_hardlink(
    v2t: &V2Target,
    source_dir: &Path,
    has_post_stage: bool,
) -> bool {
    if cfg!(target_os = "macos") {
        // On APFS, both `copy_dir_recursive` and `link_dir_recursive` use 1-syscall
        // directory `clonefile(CLONE_NOFOLLOW)` first; on HFS+/non-APFS fallback,
        // copying guarantees independent inodes.
        return true;
    }
    if has_post_stage
        || v2t.target.patch_fingerprint.is_some()
        || v2t.project_scope.is_some()
        || v2t.target.materialization != Materialization::CasBacked
        || GENERATED_INTO_PACKAGES.contains(&v2t.target.name.as_str())
    {
        return true;
    }
    package_has_install_scripts(source_dir)
}

fn package_has_install_scripts(source_dir: &Path) -> bool {
    let pkg_json = source_dir.join("package.json");
    let Ok(bytes) = lpm_common::read_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return false;
    };
    if !bytes.windows(9).any(|w| w == b"\"scripts\"") {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let Some(scripts) = value.get("scripts").and_then(serde_json::Value::as_object) else {
        return false;
    };
    ["preinstall", "install", "postinstall", "prepare"]
        .iter()
        .any(|phase| {
            scripts
                .get(*phase)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|cmd| !cmd.trim().is_empty())
        })
}

fn strip_internal_store_markers(pkg_dir: &Path) {
    for &marker in STORE_INTERNAL_MARKERS {
        let path = pkg_dir.join(marker);
        if path.symlink_metadata().is_ok() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn create_internal_dep_symlinks(
    staging_nm: &Path,
    staging_pkg_dir: &Path,
    pkg_name: &str,
    deps: &[DepLink],
    store_root: &Path,
) -> Result<(), LpmError> {
    let mut created_scopes: HashSet<String> = HashSet::new();
    for dep in deps {
        let is_self_name = dep.local == pkg_name;
        let (link_path, rel_target, abs_target) = if is_self_name {
            let nested_nm = staging_pkg_dir.join("node_modules");
            std::fs::create_dir_all(&nested_nm).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create nested node_modules {}: {e}",
                    nested_nm.display()
                ))
            })?;
            let link_path = nested_nm.join(&dep.local);
            let rel_target = relative_nested_dep_target(pkg_name, &dep.local, &dep.target);
            let abs_target = store_root
                .join(dep.target.dir_name())
                .join("node_modules")
                .join(dep.target.name());
            (link_path, rel_target, abs_target)
        } else {
            let link_path = staging_nm.join(&dep.local);
            let rel_target = relative_internal_dep_target(&dep.local, &dep.target);
            let abs_target = store_root
                .join(dep.target.dir_name())
                .join("node_modules")
                .join(dep.target.name());
            (link_path, rel_target, abs_target)
        };

        if let Some((scope, _)) = dep.local.split_once('/') {
            let scope_key = if is_self_name {
                format!("nested:{scope}")
            } else {
                scope.to_owned()
            };
            if created_scopes.insert(scope_key)
                && let Some(parent) = link_path.parent()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create scope parent {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        create_relative_dir_symlink(&rel_target, &abs_target, &link_path)?;
    }
    Ok(())
}

/// Create a directory symlink using the exact relative target on Unix, and
/// falling back to `create_dir_symlink_or_junction` with the absolute target
/// on Windows (where junctions require absolute paths).
pub(super) fn create_relative_dir_symlink(
    rel_target: &Path,
    abs_target: &Path,
    link_path: &Path,
) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        let _ = abs_target;
        std::os::unix::fs::symlink(rel_target, link_path).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to symlink {} -> {}: {e}",
                link_path.display(),
                rel_target.display()
            ))
        })
    }
    #[cfg(windows)]
    {
        let _ = rel_target;
        create_dir_symlink_or_junction(abs_target, link_path).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to link {} -> {}: {e}",
                link_path.display(),
                abs_target.display()
            ))
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_project_link_dir(
    staging_dir: &Path,
    final_dir: &Path,
    store_root: &Path,
    seq: u64,
    replace_existing: bool,
    key: &GraphKey,
    v2t: &V2Target,
    deps: &[DepLink],
    store: &Store,
) -> Result<(), LpmError> {
    match std::fs::rename(staging_dir, final_dir) {
        Ok(()) => Ok(()),
        Err(_) if final_dir.symlink_metadata().is_ok() => {
            // Under concurrent workspace member installs, if another worker already
            // published the identical, complete content-addressed graph key and we
            // are not forcing a replacement, keep the live entry untouched so
            // concurrent readers never observe a transiently missing directory.
            if !replace_existing && is_project_link_entry_reusable(final_dir, key, v2t, deps, store)
            {
                let _ = remove_path_entry(staging_dir);
                return Ok(());
            }
            let backup = store_root.join(format!(".tmp-old-{}-{seq}", std::process::id()));
            if std::fs::rename(final_dir, &backup).is_ok() {
                match std::fs::rename(staging_dir, final_dir) {
                    Ok(()) => {
                        let _ = remove_path_entry(&backup);
                        Ok(())
                    }
                    Err(err) => {
                        let _ = std::fs::rename(&backup, final_dir);
                        Err(LpmError::Store(format!(
                            "project-local virtual store: failed to swap {} into place: {err}",
                            final_dir.display()
                        )))
                    }
                }
            } else if is_project_link_entry_reusable(final_dir, key, v2t, deps, store) {
                let _ = remove_path_entry(staging_dir);
                Ok(())
            } else {
                remove_path_entry(final_dir).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to replace {}: {e}",
                        final_dir.display()
                    ))
                })?;
                std::fs::rename(staging_dir, final_dir).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to rename {} -> {}: {e}",
                        staging_dir.display(),
                        final_dir.display()
                    ))
                })
            }
        }
        Err(e) => Err(LpmError::Store(format!(
            "project-local virtual store: failed to publish {}: {e}",
            final_dir.display()
        ))),
    }
}

/// `#9` Create or remove `<project>/node_modules/.lpm/node_modules/<pkg>`
/// hidden private fallback symlinks for transitive dependencies.
///
/// Deterministic winner selection per package name:
/// 1. Direct dependency beats transitive dependency.
/// 2. Higher parsed semver wins (ties broken by raw version string).
/// 3. Lexicographically smallest `GraphKey::dir_name()`.
pub(super) fn reconcile_hidden_fallback_node_modules(
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    _linker_mode: LinkerMode,
    strict_hoist: bool,
    prune_unlisted: bool,
) -> Result<usize, LpmError> {
    let hidden_nm = virtual_store_root.join(PROJECT_HIDDEN_NODE_MODULES);
    if strict_hoist {
        if hidden_nm.symlink_metadata().is_ok() {
            remove_node_modules_entry(&hidden_nm, "hidden private fallback node_modules")?;
        }
        return Ok(0);
    }

    // Pick deterministic winner for every package name in the resolved graph.
    let mut winners: BTreeMap<&str, (&V2Target, Arc<GraphKey>)> = BTreeMap::new();
    for v2t in targets {
        let Some(key) = key_map.get_for(v2t) else {
            continue;
        };
        let name = v2t.target.name.as_str();
        if !is_safe_root_link_name(name) {
            continue;
        }
        let replace = match winners.get(name) {
            None => true,
            Some((current, current_key)) => {
                hidden_fallback_ranks_higher(v2t, key, current, current_key)
            }
        };
        if replace {
            winners.insert(name, (v2t.as_ref(), Arc::clone(key)));
        }
    }

    std::fs::create_dir_all(&hidden_nm).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to create {}: {e}",
            hidden_nm.display()
        ))
    })?;
    ensure_real_dir(&hidden_nm, "hidden fallback node_modules")?;

    if prune_unlisted {
        let desired_names: HashSet<&str> = winners.keys().copied().collect();
        prune_hidden_fallback_dir(&hidden_nm, &desired_names)?;
    }

    let store_root = virtual_store_root;
    let mut created_scopes: HashSet<&str> = HashSet::new();
    for (&pkg_name, (_, key)) in &winners {
        let link_path = hidden_nm.join(pkg_name);
        if let Some((scope, _)) = pkg_name.split_once('/')
            && created_scopes.insert(scope)
        {
            let scope_dir = hidden_nm.join(scope);
            std::fs::create_dir_all(&scope_dir).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create hidden fallback scope {}: {e}",
                    scope_dir.display()
                ))
            })?;
        }
        let rel_target = relative_hidden_fallback_target(pkg_name, key);
        let abs_target = store_root
            .join(key.dir_name())
            .join("node_modules")
            .join(key.name());
        reconcile_relative_symlink(&link_path, &rel_target, &abs_target)?;
    }

    Ok(winners.len())
}

fn hidden_fallback_ranks_higher(
    candidate: &V2Target,
    candidate_key: &GraphKey,
    current: &V2Target,
    current_key: &GraphKey,
) -> bool {
    if candidate.target.is_direct != current.target.is_direct {
        return candidate.target.is_direct;
    }
    let cmp_ver = match (
        lpm_semver::Version::parse(&candidate.target.version),
        lpm_semver::Version::parse(&current.target.version),
    ) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => candidate.target.version.cmp(&current.target.version),
    };
    if cmp_ver != std::cmp::Ordering::Equal {
        return cmp_ver == std::cmp::Ordering::Greater;
    }
    candidate_key.dir_name() < current_key.dir_name()
}

fn prune_hidden_fallback_dir(hidden_nm: &Path, desired: &HashSet<&str>) -> Result<(), LpmError> {
    let Ok(entries) = std::fs::read_dir(hidden_nm) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('@')
            && path
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
        {
            let mut remaining = 0usize;
            if let Ok(children) = std::fs::read_dir(&path) {
                for child in children.flatten() {
                    let child_name = child.file_name();
                    let full = format!("{name_str}/{}", child_name.to_string_lossy());
                    if !desired.contains(full.as_str()) {
                        remove_node_modules_entry(&child.path(), "stale hidden fallback entry")?;
                    } else {
                        remaining += 1;
                    }
                }
            }
            if remaining == 0 {
                let _ = std::fs::remove_dir(&path);
            }
        } else if !desired.contains(name_str.as_ref()) {
            remove_node_modules_entry(&path, "stale hidden fallback entry")?;
        }
    }
    Ok(())
}

pub(super) fn reconcile_relative_symlink(
    link_path: &Path,
    rel_target: &Path,
    abs_target: &Path,
) -> Result<(), LpmError> {
    let matches_existing = || -> bool {
        if let Ok(existing) = std::fs::read_link(link_path) {
            #[cfg(unix)]
            {
                existing == rel_target
            }
            #[cfg(windows)]
            {
                lpm_common::link_targets_equivalent(&existing, link_path, abs_target)
            }
        } else {
            false
        }
    };
    if matches_existing() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let _ = abs_target;
        match std::os::unix::fs::symlink(rel_target, link_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if matches_existing() {
                    return Ok(());
                }
                // Replace atomically via sibling temp symlink + rename so concurrent
                // workspace members never observe a transiently missing symlink or EEXIST.
                if let Some(parent) = link_path.parent() {
                    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_link =
                        parent.join(format!(".lpm-tmp-link-{}-{seq}", std::process::id()));
                    if std::os::unix::fs::symlink(rel_target, &tmp_link).is_ok() {
                        if std::fs::rename(&tmp_link, link_path).is_ok() {
                            return Ok(());
                        }
                        let _ = std::fs::remove_file(&tmp_link);
                    }
                }
                if link_path.symlink_metadata().is_ok() {
                    remove_node_modules_entry(link_path, "replaced symlink")?;
                }
                match std::os::unix::fs::symlink(rel_target, link_path) {
                    Ok(()) => Ok(()),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::AlreadyExists && matches_existing() =>
                    {
                        Ok(())
                    }
                    Err(e) => Err(LpmError::Store(format!(
                        "project-local virtual store: failed to symlink {} -> {}: {e}",
                        link_path.display(),
                        rel_target.display()
                    ))),
                }
            }
            Err(e) => Err(LpmError::Store(format!(
                "project-local virtual store: failed to symlink {} -> {}: {e}",
                link_path.display(),
                rel_target.display()
            ))),
        }
    }
    #[cfg(windows)]
    {
        if link_path.symlink_metadata().is_ok() {
            remove_node_modules_entry(link_path, "replaced symlink")?;
        }
        create_relative_dir_symlink(rel_target, abs_target, link_path)
    }
}

/// `#17` Ownership-aware reconciliation of `<project>/node_modules/`.
///
/// - When a foreign package manager marker is detected (`.package-lock.json`,
///   `.pnpm`, `.modules.yaml`, `.yarn-integrity`, `.yarn-state.yml`, `.bun`)
///   and `.lpm/.manifest.json` is absent, purge foreign entries and markers so
///   foreign packages cannot shadow LPM packages.
/// - When `.lpm/.manifest.json` exists (LPM-owned), remove ONLY entries owned
///   by LPM (present in `previous.root_entries` or symlinks pointing into `.lpm`
///   or `~/.lpm/store`) and preserve unknown user directories untouched!
pub(super) fn reconcile_project_node_modules_with_ownership(
    project_dir: &Path,
    targets: &[Arc<V2Target>],
    self_package_name: Option<&str>,
) -> Result<(), LpmError> {
    let nm = project_dir.join("node_modules");
    let entries = match std::fs::read_dir(&nm) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LpmError::Store(format!(
                "project-local virtual store: failed to read {}: {e}",
                nm.display()
            )));
        }
    };

    let mut desired = HashSet::new();
    for v2t in targets {
        desired.extend(root_link_names(&v2t.target));
    }
    if let Some(self_name) = self_package_name
        && is_safe_root_link_name(self_name)
    {
        desired.insert(self_name.to_string());
    }
    let desired_scopes: HashSet<&str> = desired
        .iter()
        .filter_map(|name| name.split_once('/').map(|(scope, _)| scope))
        .collect();

    let previous_manifest = ProjectOwnershipManifest::read_from(project_dir);
    let foreign_manager = detect_foreign_package_manager(project_dir);
    if let Some(marker) = foreign_manager {
        tracing::info!(
            marker,
            project = %project_dir.display(),
            "detected foreign package manager tree in node_modules; replacing with LPM-managed layout"
        );
    }

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".bin" {
            continue;
        }
        if lpm_common::atomic_write::is_atomic_temp_name(&name_str) {
            remove_abandoned_temporary(&path)?;
            continue;
        }
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let is_real_dir = meta.is_dir() && !is_symlink_or_junction(&meta);
        if name_str == PROJECT_VIRTUAL_STORE_DIR && is_real_dir {
            continue;
        }
        if name_str.starts_with('@') {
            if is_real_dir {
                let remaining = reconcile_scoped_dir_with_ownership(
                    &path,
                    &name_str,
                    &desired,
                    previous_manifest.as_ref(),
                    foreign_manager.is_some(),
                )?;
                if remaining == 0 {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
            if desired_scopes.contains(name_str.as_ref()) {
                // Never allow a symlinked `@scope` parent to redirect root symlink writes.
                remove_node_modules_entry(&path, "symlinked scope parent")?;
                continue;
            }
        }
        if desired.contains(name_str.as_ref()) {
            continue;
        }
        let is_link = is_symlink_or_junction(&meta);
        let should_remove = if foreign_manager.is_some() {
            true
        } else if let Some(ref prev) = previous_manifest {
            prev.root_entries.contains(name_str.as_ref())
                || is_link
                || is_lpm_managed_symlink(&path)
        } else {
            // Upgrade from legacy LPM v2 (no manifest yet): remove LPM symlinks
            // and known LPM markers, preserving unknown user directories.
            is_link || is_lpm_managed_symlink(&path) || name_str == ".lpm-metadata.json"
        };
        if should_remove {
            remove_node_modules_entry(&path, "stale node_modules entry")?;
        }
    }

    Ok(())
}

fn reconcile_scoped_dir_with_ownership(
    scope_dir: &Path,
    scope_name: &str,
    desired: &HashSet<String>,
    previous_manifest: Option<&ProjectOwnershipManifest>,
    is_foreign_tree: bool,
) -> Result<usize, LpmError> {
    let entries = std::fs::read_dir(scope_dir).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to read {}: {e}",
            scope_dir.display()
        ))
    })?;
    let mut remaining = 0usize;
    for entry in entries.flatten() {
        let child_path = entry.path();
        let child_name = entry.file_name();
        let child_str = child_name.to_string_lossy();
        if lpm_common::atomic_write::is_atomic_temp_name(&child_str) {
            if !remove_abandoned_temporary(&child_path)? {
                remaining += 1;
            }
            continue;
        }
        let full_name = format!("{scope_name}/{child_str}");
        if desired.contains(&full_name) {
            remaining += 1;
            continue;
        }
        let is_link = child_path
            .symlink_metadata()
            .is_ok_and(|meta| is_symlink_or_junction(&meta));
        let should_remove = if is_foreign_tree {
            true
        } else if let Some(prev) = previous_manifest {
            prev.root_entries.contains(&full_name) || is_link || is_lpm_managed_symlink(&child_path)
        } else {
            is_link || is_lpm_managed_symlink(&child_path)
        };
        if should_remove {
            remove_node_modules_entry(&child_path, "stale scoped node_modules entry")?;
        } else {
            remaining += 1;
        }
    }
    Ok(remaining)
}

fn is_lpm_managed_symlink(path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    let text = target.to_string_lossy();
    text.starts_with(".lpm/")
        || text.starts_with("../.lpm/")
        || text.starts_with(".lpm\\")
        || text.starts_with("..\\.lpm\\")
        || text.contains("/node_modules/.lpm/")
        || text.contains("\\node_modules\\.lpm\\")
        || text.contains("/.lpm/store/")
        || text.contains("\\.lpm\\store\\")
        || text.contains("/.lpm/wrappers/")
        || text.contains("\\.lpm\\wrappers\\")
}

/// Prune stale `<old_key>/` entries and legacy `.lpm/compat` inside
/// `virtual_store_root`.
pub(super) fn prune_stale_project_store_entries(
    virtual_store_root: &Path,
    active_keys: &HashSet<&str>,
) -> Result<(), LpmError> {
    let Ok(entries) = std::fs::read_dir(virtual_store_root) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == PROJECT_MANIFEST_FILENAME
            || name_str == PROJECT_HIDDEN_NODE_MODULES
            || name_str == ".workspace-member-bins"
            || name_str == ".workspace-member-bins-unbuilt"
            || name_str == ".package-copies"
        {
            continue;
        }
        if name_str.starts_with(".tmp-") {
            let _ = remove_node_modules_entry(&path, "stale staging dir");
            continue;
        }
        if !active_keys.contains(name_str.as_ref()) {
            remove_node_modules_entry(&path, "stale project-local virtual store entry")?;
        }
    }
    Ok(())
}

/// Collect the current ownership manifest and write it atomically.
pub(super) fn write_project_ownership_manifest(
    project_dir: &Path,
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    self_package_name: Option<&str>,
    linker_mode: LinkerMode,
    strict_hoist: bool,
) -> Result<(), LpmError> {
    let mut root_entries = BTreeSet::new();
    let mut store_keys = BTreeSet::new();
    for v2t in targets {
        for root_name in root_link_names(&v2t.target) {
            root_entries.insert(root_name);
        }
        if let Some(key) = key_map.get_for(v2t) {
            store_keys.insert(key.dir_name().to_string());
        }
    }
    if let Some(self_name) = self_package_name
        && is_safe_root_link_name(self_name)
    {
        root_entries.insert(self_name.to_string());
    }
    let local_store_dir = project_virtual_store_root(project_dir);
    let virtual_store_rel = pathdiff::diff_paths(virtual_store_root, &local_store_dir).map(|rel| {
        let s = rel.to_string_lossy().replace('\\', "/");
        if s.is_empty() { ".".to_string() } else { s }
    });
    let manifest = ProjectOwnershipManifest {
        schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
        layout: PROJECT_MANIFEST_LAYOUT.to_string(),
        linker_mode: linker_mode.as_str().to_string(),
        strict_hoist,
        virtual_store_rel,
        root_entries,
        store_keys,
    };
    manifest.write_atomic(project_dir)
}

/// Resolve all relative root symlink pairs for `targets`.
pub(super) fn collect_relative_root_symlinks(
    project_dir: &Path,
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
) -> Result<Vec<(String, PathBuf, PathBuf)>, LpmError> {
    let mut items = Vec::with_capacity(targets.len());
    let mut seen_names: HashMap<String, usize> = HashMap::with_capacity(targets.len());
    for v2t in targets {
        let names = root_link_names(&v2t.target);
        if names.is_empty() {
            continue;
        }
        let key = key_map.get_for(v2t).ok_or_else(|| {
            LpmError::Store(format!(
                "project-local virtual store: missing graph key for {}@{}",
                v2t.target.name, v2t.target.version
            ))
        })?;
        let abs_target = link_package_dir_in(virtual_store_root, key);
        for root_name in names {
            let rel_target =
                relative_root_link_target(project_dir, virtual_store_root, &root_name, key);
            if let Some(&existing_idx) = seen_names.get(&root_name) {
                items[existing_idx] = (root_name, rel_target, abs_target.clone());
            } else {
                seen_names.insert(root_name.clone(), items.len());
                items.push((root_name, rel_target, abs_target.clone()));
            }
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinkTarget;

    fn make_test_v2_target(name: &str, version: &str, is_direct: bool) -> V2Target {
        V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                name,
                version,
                "registry+npm",
                "sha512-test",
            ),
            target: Arc::new(LinkTarget {
                name: name.to_string(),
                version: version.to_string(),
                store_path: PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct,
                root_link_names: None,
                wrapper_id: None,
                materialization: Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: "sha512-test".to_string(),
            project_scope: None,
            verified_object_integrity: None,
            fresh_object: None,
        }
    }

    #[test]
    fn hidden_fallback_ranking_prefers_direct_then_higher_semver_then_dir_name() {
        let direct_old = make_test_v2_target("pkg", "1.0.0", true);
        let direct_old_key = GraphKey::linked("pkg", "1.0.0", &[0xbb; 32], &[0xbb; 32]);
        let transitive_new = make_test_v2_target("pkg", "2.0.0", false);
        let transitive_new_key = GraphKey::linked("pkg", "2.0.0", &[0xaa; 32], &[0xaa; 32]);
        assert!(hidden_fallback_ranks_higher(
            &direct_old,
            &direct_old_key,
            &transitive_new,
            &transitive_new_key,
        ));
        assert!(!hidden_fallback_ranks_higher(
            &transitive_new,
            &transitive_new_key,
            &direct_old,
            &direct_old_key,
        ));

        let transitive_older = make_test_v2_target("pkg", "1.9.0", false);
        let transitive_older_key = GraphKey::linked("pkg", "1.9.0", &[0xaa; 32], &[0xaa; 32]);
        assert!(hidden_fallback_ranks_higher(
            &transitive_new,
            &transitive_new_key,
            &transitive_older,
            &transitive_older_key,
        ));

        let tie_a = make_test_v2_target("pkg", "2.0.0", false);
        let tie_b = make_test_v2_target("pkg", "2.0.0", false);
        let key_1 = GraphKey::linked("pkg", "2.0.0", &[0x01; 32], &[0x01; 32]);
        let key_2 = GraphKey::linked("pkg", "2.0.0", &[0x02; 32], &[0x02; 32]);
        let (smaller_key, larger_key) = if key_1.dir_name() < key_2.dir_name() {
            (&key_1, &key_2)
        } else {
            (&key_2, &key_1)
        };
        assert!(hidden_fallback_ranks_higher(
            &tie_a,
            smaller_key,
            &tie_b,
            larger_key
        ));
        assert!(!hidden_fallback_ranks_higher(
            &tie_b,
            larger_key,
            &tie_a,
            smaller_key
        ));
    }

    #[test]
    fn relative_symlink_targets_compute_exact_depths_for_unscoped_scoped_and_nested() {
        let unscoped_key = GraphKey::linked("chalk", "5.3.0", &[0x11; 32], &[0x22; 32]);
        let scoped_key = GraphKey::linked("@types/node", "20.0.0", &[0x33; 32], &[0x44; 32]);
        let unscoped_dir = unscoped_key.dir_name();
        let scoped_dir = scoped_key.dir_name();

        let project = Path::new("/repo/packages/app");
        let standalone_store = project.join("node_modules/.lpm");
        let shared_store = Path::new("/repo/node_modules/.lpm");

        assert_eq!(
            relative_root_link_target(project, &standalone_store, "chalk", &unscoped_key),
            PathBuf::from(format!(".lpm/{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_root_link_target(project, &standalone_store, "@types/node", &scoped_key),
            PathBuf::from(format!("../.lpm/{scoped_dir}/node_modules/@types/node"))
        );
        assert_eq!(
            relative_root_link_target(project, shared_store, "chalk", &unscoped_key),
            PathBuf::from(format!(
                "../../../node_modules/.lpm/{unscoped_dir}/node_modules/chalk"
            ))
        );
        assert_eq!(
            relative_root_link_target(project, shared_store, "@types/node", &scoped_key),
            PathBuf::from(format!(
                "../../../../node_modules/.lpm/{scoped_dir}/node_modules/@types/node"
            ))
        );

        assert_eq!(
            relative_internal_dep_target("chalk", &unscoped_key),
            PathBuf::from(format!("../../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_internal_dep_target("@types/node", &scoped_key),
            PathBuf::from(format!("../../../{scoped_dir}/node_modules/@types/node"))
        );
        assert_eq!(
            relative_nested_dep_target("pangea", "pangea", &unscoped_key),
            PathBuf::from(format!("../../../../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_nested_dep_target("@scope/pkg", "@scope/pkg", &scoped_key),
            PathBuf::from(format!(
                "../../../../../../{scoped_dir}/node_modules/@types/node"
            ))
        );
        assert_eq!(
            relative_hidden_fallback_target("chalk", &unscoped_key),
            PathBuf::from(format!("../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_hidden_fallback_target("@types/node", &scoped_key),
            PathBuf::from(format!("../../{scoped_dir}/node_modules/@types/node"))
        );
    }

    #[test]
    fn foreign_package_manager_detection_recognizes_markers_and_ignores_lpm_trees() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        assert_eq!(detect_foreign_package_manager(project), None);

        std::fs::write(nm.join(".package-lock.json"), b"{}").unwrap();
        assert_eq!(
            detect_foreign_package_manager(project),
            Some(".package-lock.json")
        );
        std::fs::remove_file(nm.join(".package-lock.json")).unwrap();

        std::fs::create_dir_all(nm.join(".pnpm")).unwrap();
        assert_eq!(detect_foreign_package_manager(project), Some(".pnpm"));
        std::fs::remove_dir_all(nm.join(".pnpm")).unwrap();

        // Once LPM's own manifest exists, normal LPM installs are never misclassified.
        std::fs::create_dir_all(nm.join(".lpm")).unwrap();
        std::fs::write(nm.join(".lpm/.manifest.json"), b"{}").unwrap();
        assert_eq!(detect_foreign_package_manager(project), None);
    }

    #[test]
    fn ownership_manifest_roundtrips_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "hoisted".to_string(),
            strict_hoist: true,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::from(["lodash".to_string(), "@scope/pkg".to_string()]),
            store_keys: BTreeSet::from(["lodash@4.17.21+0123456789abcdef".to_string()]),
        };
        manifest.write_atomic(project).unwrap();

        let loaded =
            ProjectOwnershipManifest::read_from(project).expect("manifest should be readable");
        assert_eq!(loaded, manifest);
    }
}
