use lpm_store::V2BaselineIndex;
use std::path::{Path, PathBuf};

#[cfg(test)]
pub(super) fn live_package_dir(
    project_dir: &Path,
    name: &str,
    version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
    baseline_index: Option<&V2BaselineIndex>,
) -> std::path::PathBuf {
    live_package_dir_for_root(
        project_dir,
        name,
        version,
        wrapper_id,
        store_path,
        baseline_index,
        None,
    )
}

pub(super) fn live_package_dir_for_root(
    project_dir: &Path,
    name: &str,
    version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
    baseline_index: Option<&V2BaselineIndex>,
    explicit_lpm_root: Option<&lpm_common::LpmRoot>,
) -> std::path::PathBuf {
    let owned_root;
    let resolved_root = match explicit_lpm_root {
        Some(root) => Some(root),
        None => {
            owned_root = super::active_rebuild_lpm_root().ok();
            owned_root.as_ref()
        }
    };
    let virtual_store = resolved_root.map(|root| {
        lpm_store::v2::Store::from_lpm_root_for_version(root, lpm_store::StoreVersion::from_env())
    });
    live_package_dir_with_v2(
        project_dir,
        name,
        version,
        wrapper_id,
        store_path,
        virtual_store.as_ref(),
        baseline_index,
    )
}

/// Test-friendly variant of [`live_package_dir`] that takes the v2
/// store handle explicitly instead of resolving it from the
/// environment. Production callers use the env-coupled wrapper.
///
/// The optional `baseline_index` is the project-
/// scoped lookup the transitive-fallback branch uses. When present
/// it's authoritative — the global `find_link_package_dir` walk is
/// only used as a backstop for callers that haven't built an index
/// (test fixtures, defensive paths). Under same-coordinate same-coord
/// coexistence the global walk can return the wrong sibling
/// project's link entry; the project-scoped index is the correct
/// disambiguation.
pub(super) fn live_package_dir_with_v2(
    project_dir: &Path,
    name: &str,
    version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
    v2_store: Option<&lpm_store::v2::Store>,
    baseline_index: Option<&V2BaselineIndex>,
) -> std::path::PathBuf {
    let layout = lpm_linker::LayoutPaths::for_project(project_dir);
    let nm = project_dir.join("node_modules");

    // Isolated layout (default): `<wrapper-root>/<segment>/node_modules/<name>/`.
    //
    // — wrapper root is `<project>/.lpm/wrappers/`, resolved
    // through `LayoutPaths` so a future shape change is a single-file edit.
    //
    // segment shape comes from
    // [`LayoutPaths::wrapper_segment`], the same helper
    // [`lpm_linker::LinkTarget::wrapper_segment`] delegates to. For
    // Registry sources `wrapper_id` is `None` and the segment is
    // `<safe>@<version>`; for Tarball / Directory / Link / Git the
    // segment is `<safe>+<wid>`. Previously the inline `<safe>@<version>`
    // shape silently missed every non-Registry scripted package — its
    // wrapper probe failed and the lifecycle script ran from the store
    // path (or, after the store-path guard, hard-errored under the new `prepare_live_package_dir`).
    let segment = lpm_linker::LayoutPaths::wrapper_segment(name, version, wrapper_id);
    let isolated = layout
        .isolated_wrapper_dir(&segment)
        .join("node_modules")
        .join(name);
    if isolated.is_dir() {
        return isolated;
    }

    // Flat hoisted layout: `store_path` is already the exact physical package
    // directory inside `<project>/node_modules/` (either root or nested under
    // `<parent>/node_modules/<name>/`). Return it directly so nested versions
    // never collapse onto a different root version at `node_modules/<name>`.
    if store_path
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta))
        && path_resolves_under(store_path, &nm)
        && !path_resolves_under(store_path, &nm.join(".lpm"))
    {
        return store_path.to_path_buf();
    }

    // Hoisted layout: node_modules/<name>/. Doesn't disambiguate
    // version conflicts (a different version nested under a parent
    // would not be found by this probe), but covers the common case.
    //
    // Under virtual-store mode the project's `node_modules/<name>` may point at
    // a project-local compatibility copy for direct-bin runtime
    // behavior. Lifecycle scripts must mutate the store link entry
    // instead, so compatibility copies fall through to the indexed
    // virtual-store
    // lookup below.
    let hoisted = nm.join(name);
    if hoisted.is_dir() {
        let (virtual_links_root, _) =
            lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
        let compatibility_root = nm.join(".lpm").join("compat");
        if (path_resolves_under(&hoisted, &virtual_links_root)
            || path_resolves_under(&hoisted, &nm.join(".lpm")))
            && !path_resolves_under(&hoisted, &compatibility_root)
            && let Ok(resolved) = std::fs::canonicalize(&hoisted)
        {
            return resolved;
        }
        if !path_resolves_under(&hoisted, &compatibility_root) {
            return hoisted;
        }
    }

    // Virtual-store walk for transitive lifecycle scripts.
    // Direct deps are covered by the previous branch via the
    // project-side symlink; transitives have no project-root symlink,
    // so without a store walk they'd fall through to the pathological
    // store_path fallback (which isn't meaningful for a virtual store,
    // because it doesn't populate v1's package directory layout).
    //
    // Authoritative path: consult the project-scoped
    // `V2BaselineIndex`. Its BFS over `LinkMeta.deps` reaches every
    // transitive that THIS project actually uses, and a hit there is
    // unambiguously the right link entry under same-coordinate same-coord
    // coexistence (a sibling project's patched copy can't appear in
    // a project that didn't symlink it).
    if let Some(index) = baseline_index
        && let Some(b) = index.lookup(name, version)
    {
        return b.package_dir.clone();
    }
    if let Some(local_pkg) = find_project_local_link_package_dir(project_dir, name, version) {
        return local_pkg;
    }
    // Backstop for callers without an index in scope (test fixtures,
    // defensive paths). The global walk is correct when only one link
    // entry exists per `(name, version)`. When duplicates exist on
    // disk, this branch may pick the wrong entry; the indexed path
    // above covers every reachable production path.
    if let Some(store) = v2_store
        && let Ok(Some(v2_pkg)) = store.find_link_package_dir(name, version)
    {
        return v2_pkg;
    }

    // Pathological fallback: package isn't linked. Lifecycle scripts
    // shouldn't reach this code path (they're gated on linked + scripted
    // upstream), but if they do, preserve existing behavior so the
    // failure mode at least matches what users were already seeing.
    store_path.to_path_buf()
}

/// Resolve the live per-package directory and detach any shared inodes
/// left by legacy or externally-created layouts before lifecycle writes.
///
/// Composes [`live_package_dir`] (which only finds the path) with
/// [`lpm_linker::detach_package_hardlinks`] (which breaks shared inodes on
/// Linux and Windows NTFS and is a no-op on macOS APFS). On non-CoW Linux and
/// Windows NTFS, project-local virtual-store entries hardlink immutable CAS
/// files under `--policy=deny` (including `@prisma/client`), so this pass is
/// the load-bearing safety boundary before any lifecycle script writes. The
/// single entry point is the load-bearing safety boundary for the rebuild loop,
/// and exposing it as a function lets the test suite assert the composition
/// end-to-end without spinning up the full async [`run`] machinery.
///
/// **Why the guard is store-root based, not a byte-equal
/// `live != store_path` check.** The earlier draft used `PathBuf`
/// equality, which would silently miss a future [`live_package_dir`]
/// change that produced a structurally-different fallback anywhere
/// under `~/.lpm/store/`. The semantic guard rejects canonical store
/// bytes while allowing virtual-store link entries under
/// `store/v{2,3}/links/`, because those entries are the mutable package
/// directories scripts are supposed to build in.
///
/// Before this guard, the function returned `Ok(store_path)` whenever
/// the live probe fell through to a canonical store path. The caller then
/// chdir'd into immutable source bytes for the lifecycle script, so any
/// direct write silently corrupted the source for future installs. The
/// guard closes that hole while preserving the intended lifecycle
/// locations under `store/v{2,3}/links/<key>/node_modules/<pkg>`.
///
/// Returns the layout-aware live directory on success, or a human-
/// readable failure string on detach error or unlinked-package
/// fallback. The error string is caller-formatted (printed to stdout
/// in pretty mode + stderr always for JSON consumers) so this
/// function itself stays free of UI concerns.
#[cfg(test)]
pub(super) fn prepare_live_package_dir(
    project_dir: &Path,
    pkg_name: &str,
    pkg_version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
    store_root: &Path,
    baseline_index: Option<&V2BaselineIndex>,
) -> Result<PathBuf, String> {
    prepare_live_package_dir_for_root(
        project_dir,
        pkg_name,
        pkg_version,
        wrapper_id,
        store_path,
        store_root,
        baseline_index,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_live_package_dir_for_root(
    project_dir: &Path,
    pkg_name: &str,
    pkg_version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
    store_root: &Path,
    baseline_index: Option<&V2BaselineIndex>,
    explicit_lpm_root: Option<&lpm_common::LpmRoot>,
) -> Result<PathBuf, String> {
    let live = if path_is_virtual_link_entry(store_path, project_dir, store_root) {
        store_path.to_path_buf()
    } else {
        live_package_dir_for_root(
            project_dir,
            pkg_name,
            pkg_version,
            wrapper_id,
            store_path,
            baseline_index,
            explicit_lpm_root,
        )
    };

    let is_virtual_link_entry = path_is_virtual_link_entry(&live, project_dir, store_root);
    if !is_virtual_link_entry && path_lives_in_protected_store_area(&live, store_root) {
        return Err(format!(
            "package {pkg_name}@{pkg_version} not linked into project — \
             refusing to run lifecycle script inside the store. \
             Run `lpm install` to materialize the wrapper tree, then retry."
        ));
    }
    if !is_virtual_link_entry && path_is_symlink(&live) {
        return Err(format!(
            "package {pkg_name}@{pkg_version} resolved to a symlinked lifecycle directory at {}",
            live.display()
        ));
    }

    if let Err(e) = lpm_linker::detach_package_hardlinks(&live) {
        return Err(format!("hardlink detach failed: {e}"));
    }

    Ok(live)
}

fn path_lives_in_protected_store_area(path: &Path, store_root: &Path) -> bool {
    path.starts_with(store_root) || path_resolves_under(path, store_root)
}

fn path_resolves_under(path: &Path, root: &Path) -> bool {
    let canonical_path = match std::fs::canonicalize(path) {
        Ok(path) => path,
        Err(_) => return false,
    };
    let canonical_root = match std::fs::canonicalize(root) {
        Ok(root) => root,
        Err(_) => return false,
    };
    canonical_path.starts_with(canonical_root)
}

fn path_is_symlink(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
}

fn find_project_local_link_package_dir(
    project_dir: &Path,
    name: &str,
    version: &str,
) -> Option<PathBuf> {
    let (links_root, _) = lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
    let entries = std::fs::read_dir(&links_root).ok()?;
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if !entry_path.is_dir() {
            continue;
        }
        let Ok(meta) = lpm_store::v2::LinkMeta::read_from(&entry_path) else {
            continue;
        };
        if meta.name == name && meta.version == version {
            let pkg_dir = entry_path.join("node_modules").join(name);
            if pkg_dir.is_dir() {
                return Some(pkg_dir);
            }
        }
    }
    None
}

fn path_is_virtual_link_entry(path: &Path, project_dir: &Path, store_root: &Path) -> bool {
    let (resolved_links, _) = lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
    let project_links = lpm_linker::v2::project_virtual_store_root(project_dir);
    path_resolves_under(path, &resolved_links)
        || path_resolves_under(path, &project_links)
        || ["v2", "v3"]
            .iter()
            .any(|version| path_resolves_under(path, &virtual_links_root(store_root, version)))
}

fn virtual_links_root(store_root: &Path, version: &str) -> PathBuf {
    let mut root = PathBuf::with_capacity(store_root.as_os_str().len() + 9);
    root.push(store_root);
    root.push(version);
    root.push("links");
    root
}
