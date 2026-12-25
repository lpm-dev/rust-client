use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_common::symlink::{
    create_dir_symlink_or_junction, is_symlink_or_junction, remove_path_entry,
};
use lpm_store::v2::Store;

use super::V2Target;
use super::keymap::KeyMap;
use crate::LinkTarget;
use crate::validation::{
    ensure_project_node_modules_dir, ensure_project_node_modules_dir_with_status,
    ensure_real_dir_with_prefix, is_safe_node_modules_entry_name as is_safe_root_link_name,
};

/// Wipe legacy project link state so the v2 install starts clean.
pub(super) fn cleanup_v1_state(project_dir: &Path) -> Result<(), LpmError> {
    let lpm_dir = project_dir.join(".lpm");
    match lpm_dir.symlink_metadata() {
        Ok(_) => ensure_real_dir(&lpm_dir, "legacy project state")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Store(format!(
                "virtual-store linker: failed to inspect legacy project state at {}: {error}",
                lpm_dir.display()
            )));
        }
    }

    // `<project>/.lpm/wrappers/` — the v1 isolated layout.
    let v1_wrappers = lpm_dir.join("wrappers");
    if v1_wrappers.exists() {
        std::fs::remove_dir_all(&v1_wrappers).map_err(|e| {
            LpmError::Store(format!(
                "virtual-store linker: failed to wipe legacy v1 wrappers at {}: {e}",
                v1_wrappers.display()
            ))
        })?;
    }
    // `<project>/.lpm/hoisted/` — hoisted layout sidecar.
    let hoisted = lpm_dir.join("hoisted");
    if hoisted.exists() {
        std::fs::remove_dir_all(&hoisted).map_err(|e| {
            LpmError::Store(format!(
                "virtual-store linker: failed to wipe legacy hoisted state at {}: {e}",
                hoisted.display()
            ))
        })?;
    }
    Ok(())
}

pub(super) fn reconcile_project_node_modules(
    project_dir: &Path,
    targets: &[Arc<V2Target>],
    self_package_name: Option<&str>,
    preserve_internal_lpm_dir: bool,
) -> Result<(), LpmError> {
    let nm = project_dir.join("node_modules");
    let entries = match std::fs::read_dir(&nm) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LpmError::Store(format!(
                "virtual-store linker: failed to read project node_modules at {}: {e}",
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

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".bin" {
            continue;
        }
        if lpm_common::atomic_write::is_atomic_temp_name(&name) {
            remove_abandoned_temporary(&path)?;
            continue;
        }
        if (preserve_internal_lpm_dir && name == ".lpm") || name.starts_with('@') {
            let is_real_dir = path
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_dir() && !is_symlink_or_junction(&metadata));
            if preserve_internal_lpm_dir && name == ".lpm" && is_real_dir {
                continue;
            }
            if name.starts_with('@') && is_real_dir {
                if reconcile_scoped_root_dir(&path, &name, &desired)? == 0 {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
        }
        if !desired.contains(name.as_ref()) {
            remove_node_modules_entry(&path, "stale root entry")?;
        }
    }

    Ok(())
}

pub(super) fn reconcile_scoped_root_dir(
    scope_dir: &Path,
    scope_name: &str,
    desired: &HashSet<String>,
) -> Result<usize, LpmError> {
    let entries = std::fs::read_dir(scope_dir).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to read scoped node_modules dir at {}: {e}",
            scope_dir.display()
        ))
    })?;
    let mut remaining = 0usize;
    for entry in entries.flatten() {
        let child_path = entry.path();
        let child_name = entry.file_name();
        let child_name = child_name.to_string_lossy();
        if lpm_common::atomic_write::is_atomic_temp_name(&child_name) {
            if !remove_abandoned_temporary(&child_path)? {
                remaining += 1;
            }
            continue;
        }
        let full_name = format!("{scope_name}/{child_name}");
        if !desired.contains(&full_name) {
            remove_node_modules_entry(&child_path, "stale scoped root entry")?;
        } else {
            remaining += 1;
        }
    }
    Ok(remaining)
}

/// How old an atomic-write temporary in `node_modules` must be before the
/// linker takes it for one its writer abandoned. Another install writing the
/// same directory replaces its links through such temporaries, and renames
/// each into place within milliseconds.
const ABANDONED_TEMPORARY_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

fn remove_abandoned_temporary(path: &Path) -> Result<bool, LpmError> {
    let abandoned = path
        .symlink_metadata()
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|modified| {
            modified
                .elapsed()
                .is_ok_and(|age| age >= ABANDONED_TEMPORARY_AGE)
        });
    if abandoned {
        remove_node_modules_entry(path, "abandoned temporary")?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn remove_node_modules_entry(path: &Path, label: &str) -> Result<(), LpmError> {
    match remove_path_entry(path) {
        // Gone already, as another linker writing this directory can rename
        // or remove an entry between this one listing it and removing it.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound && path.symlink_metadata().is_err() =>
        {
            Ok(())
        }
        result => result.map_err(|e| {
            LpmError::Store(format!(
                "virtual-store linker: failed to remove {label} at {}: {e}",
                path.display()
            ))
        }),
    }
}

/// Create `<project>/node_modules/<root_link_name>` symlinks pointing
/// directly to the project compatibility island when present for the package's
/// canonical root name, or otherwise into the v2 store's link package dirs.
pub(super) fn create_root_symlinks(
    project_dir: &Path,
    targets: &[Arc<V2Target>],
    store: &Store,
    key_map: &KeyMap,
    compatibility_links: &super::compat_island::CompatibilityLinks,
    fresh_node_modules: bool,
) -> Result<usize, LpmError> {
    let nm = ensure_node_modules_dir(project_dir)?;

    let mut items: Vec<(String, PathBuf)> = Vec::with_capacity(targets.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(targets.len());
    let mut has_duplicates = false;
    for v2t in targets {
        let names = root_link_names(&v2t.target);
        if names.is_empty() {
            continue;
        }
        let key = key_map.get_for(v2t).ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store linker: missing graph key for {}@{} during root-symlink pass",
                v2t.target.name, v2t.target.version
            ))
        })?;
        let compat_target = compatibility_links.package_dir_for_key(key);
        let mut store_target_path: Option<PathBuf> = None;
        for root_name in names {
            let target_path: PathBuf = if root_name == v2t.target.name
                && let Some(compat_dir) = compat_target
            {
                compat_dir.to_path_buf()
            } else {
                store_target_path
                    .get_or_insert_with(|| store.paths().link_package_dir(key))
                    .clone()
            };
            items.push((root_name, target_path));
        }
    }
    for (root_name, _) in &items {
        // Fold case so case-insensitive filesystems (Windows, APFS) serialize
        // colliding root names deterministically instead of racing workers.
        if !seen.insert(root_name.to_lowercase()) {
            has_duplicates = true;
            break;
        }
    }

    // Pre-create unique `@scope` parent directories once sequentially so
    // parallel symlink workers never race on scoped parent creation and avoid
    // repeating parent validation for packages sharing a scope.
    let mut ensured_scopes: HashSet<&str> = HashSet::new();
    let mut link_path = PathBuf::with_capacity(nm.as_os_str().len() + 64);
    for (root_name, _) in &items {
        if let Some((scope, _)) = root_name.split_once('/')
            && ensured_scopes.insert(scope)
        {
            link_path.clear();
            link_path.push(&nm);
            link_path.push(root_name);
            ensure_link_parent_dir(&nm, &link_path, "root symlink")?;
        }
    }

    const PARALLEL_ROOT_SYMLINKS_MIN: usize = 16;
    const PARALLEL_ROOT_SYMLINKS_MAX_WORKERS: usize = 8;
    let workers = if !has_duplicates && items.len() >= PARALLEL_ROOT_SYMLINKS_MIN {
        lpm_common::resources::effective_cpu_count()
            .clamp(1, PARALLEL_ROOT_SYMLINKS_MAX_WORKERS)
            .min(items.len())
    } else {
        1
    };

    let fast_create_only = fresh_node_modules && !has_duplicates;
    if workers <= 1 {
        for (root_name, target_path) in &items {
            link_path.clear();
            link_path.push(&nm);
            link_path.push(root_name);
            reconcile_one_root_symlink(&link_path, target_path, fast_create_only)?;
        }
        return Ok(items.len());
    }

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const CHUNK: usize = 4;
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let nm_ref = &nm;
    let items_ref = &items;

    let run_worker = || -> Result<(), LpmError> {
        let mut local_link = PathBuf::with_capacity(nm_ref.as_os_str().len() + 64);
        while !failed.load(Ordering::Relaxed) {
            let start = next_index.fetch_add(CHUNK, Ordering::Relaxed);
            if start >= items_ref.len() {
                break;
            }
            let end = (start + CHUNK).min(items_ref.len());
            for (root_name, target_path) in &items_ref[start..end] {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                local_link.clear();
                local_link.push(nm_ref);
                local_link.push(root_name);
                if let Err(err) =
                    reconcile_one_root_symlink(&local_link, target_path, fast_create_only)
                {
                    failed.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        Ok(())
    };

    let worker_results: Vec<Result<(), LpmError>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers - 1);
        for _ in 0..(workers - 1) {
            match std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let local_res = run_worker();
        let mut results = Vec::with_capacity(handles.len() + 1);
        results.push(local_res);
        for handle in handles {
            results.push(match handle.join() {
                Ok(res) => res,
                Err(_) => Err(LpmError::Store(
                    "virtual-store linker: root-symlink worker panicked".into(),
                )),
            });
        }
        results
    });

    for result in worker_results {
        result?;
    }
    Ok(items.len())
}

fn reconcile_one_root_symlink(
    link_path: &Path,
    target_path: &Path,
    fast_create_only: bool,
) -> Result<(), LpmError> {
    if fast_create_only {
        match create_dir_symlink_or_junction(target_path, link_path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(LpmError::Store(format!(
                    "virtual-store linker: failed to create root symlink {} → {}: {e}",
                    link_path.display(),
                    target_path.display()
                )));
            }
        }
    }
    let mut exists_on_disk = true;
    match std::fs::read_link(link_path) {
        Ok(existing) if lpm_common::link_targets_equivalent(&existing, link_path, target_path) => {
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            exists_on_disk = false;
        }
        _ => {}
    }
    for attempt in 0..2u8 {
        if (exists_on_disk || attempt > 0) && link_path.symlink_metadata().is_ok() {
            let _ = remove_path_entry(link_path);
        }
        match create_dir_symlink_or_junction(target_path, link_path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt == 0 => {
                continue;
            }
            Err(e) => {
                return Err(LpmError::Store(format!(
                    "virtual-store linker: failed to create root symlink {} → {}: {e}",
                    link_path.display(),
                    target_path.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn symlink_points_to(link_path: &Path, target_path: &Path) -> bool {
    let Ok(existing_target) = std::fs::read_link(link_path) else {
        return false;
    };
    lpm_common::link_targets_equivalent(&existing_target, link_path, target_path)
}

/// Resolve a target's root-symlink filenames. Mirrors v1's contract
/// (see [`LinkTarget::root_link_names`] docs):
///
/// - `Some([])` — explicit "no root symlinks."
/// - `Some([…])` — explicit list of root names.
/// - `None` + direct dep — single root symlink at `[name]`.
/// - `None` + transitive — empty.
///
/// Filters out any name that contains a path separator or `..`
/// component — a resolver bug (or, worst case, attacker-influenced
/// `root_link_names` data on a future code path) could otherwise
/// land symlink slots outside `<project>/node_modules/`. The root-
/// symlink writer at the call site does `remove_dir_all` on the
/// computed `link_path` before creating the symlink, so a traversal
/// here would `remove_dir_all` an arbitrary path. Refuse-and-warn is
/// the same posture used by the v1 bin emitter and v2's bin loop
/// (see [`crate::validate_bin_name`]).
pub(super) fn root_link_names(target: &LinkTarget) -> Vec<String> {
    let raw: Vec<String> = if let Some(names) = &target.root_link_names {
        names.clone()
    } else if target.is_direct {
        vec![target.name.clone()]
    } else {
        Vec::new()
    };
    raw.into_iter()
        .filter(|name| {
            if is_safe_root_link_name(name) {
                true
            } else {
                tracing::warn!(
                    "virtual-store linker: rejecting unsafe root_link_name {name:?} for {}@{} \
                     — contains path separator, traversal, or null byte",
                    target.name,
                    target.version
                );
                false
            }
        })
        .collect()
}

#[inline]
pub(super) fn is_direct(target: &LinkTarget) -> bool {
    if let Some(names) = &target.root_link_names {
        return !names.is_empty();
    }
    target.is_direct
}

/// `<project>/node_modules/<self_name>` → `<project_dir>` symlink.
/// Skipped if `claimed_by_direct_dep` is true or a non-symlink entry occupies
/// the slot. Replaces stale/dangling absolute self-ref symlinks with the
/// portable relative target (`..` or `../..`).
pub(super) fn create_self_ref(
    project_dir: &Path,
    self_name: &str,
    claimed_by_direct_dep: bool,
) -> Result<bool, LpmError> {
    if !is_safe_root_link_name(self_name) {
        tracing::warn!(
            "virtual-store linker: skipping self-reference for unsafe package name: {self_name:?}"
        );
        return Ok(false);
    }
    if claimed_by_direct_dep {
        return Ok(false);
    }

    let nm = ensure_node_modules_dir(project_dir)?;
    let link_path = nm.join(self_name);
    let relative_target = if self_name.contains('/') {
        Path::new("../..")
    } else {
        Path::new("..")
    };
    if let Ok(meta) = link_path.symlink_metadata() {
        if !lpm_common::is_symlink_or_junction(&meta) {
            return Ok(false);
        }
        #[cfg(unix)]
        if std::fs::read_link(&link_path).ok().as_deref() == Some(relative_target) {
            return Ok(false);
        }
        #[cfg(windows)]
        if symlink_points_to(&link_path, project_dir) {
            return Ok(false);
        }
        remove_node_modules_entry(&link_path, "stale self-reference")?;
    }
    ensure_link_parent_dir(&nm, &link_path, "self-reference")?;
    create_dir_symlink_or_junction(relative_target, &link_path).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to create self-ref symlink {} → {}: {e}",
            link_path.display(),
            relative_target.display()
        ))
    })?;
    Ok(true)
}

pub(super) fn ensure_node_modules_dir(project_dir: &Path) -> Result<PathBuf, LpmError> {
    let nm = project_dir.join("node_modules");
    ensure_project_node_modules_dir(&nm)?;
    Ok(nm)
}

pub(super) fn ensure_node_modules_dir_with_status(
    project_dir: &Path,
) -> Result<(PathBuf, bool), LpmError> {
    let nm = project_dir.join("node_modules");
    let created_fresh = ensure_project_node_modules_dir_with_status(&nm)?;
    Ok((nm, created_fresh))
}

pub(super) fn ensure_link_parent_dir(
    root: &Path,
    link_path: &Path,
    label: &str,
) -> Result<(), LpmError> {
    let Some(parent) = link_path.parent() else {
        return Err(LpmError::Store(format!(
            "virtual-store linker: {label} path has no parent: {}",
            link_path.display()
        )));
    };
    if parent == root {
        return Ok(());
    }
    match parent.symlink_metadata() {
        Ok(metadata) => crate::validation::validate_real_dir_metadata(
            parent,
            &metadata,
            label,
            "virtual-store linker: ",
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent).map_err(|e| {
                LpmError::Store(format!(
                    "virtual-store linker: failed to create {label} parent at {}: {e}",
                    parent.display()
                ))
            })?;
            ensure_real_dir(parent, label)
        }
        Err(error) => Err(LpmError::Store(format!(
            "virtual-store linker: failed to inspect {label} parent at {}: {error}",
            parent.display()
        ))),
    }
}

pub(super) fn ensure_real_dir(path: &Path, label: &str) -> Result<(), LpmError> {
    ensure_real_dir_with_prefix(path, label, "virtual-store linker: ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_points_to_matches_relative_parent_traversal_targets() {
        let dir = tempfile::tempdir().unwrap();
        let scope_dir = dir.path().join("node_modules/@scope");
        let target_dir = dir.path().join("node_modules/.lpm/compat/pkg");
        std::fs::create_dir_all(&scope_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();

        let link_path = scope_dir.join("pkg");
        let relative_target = Path::new("../.lpm/compat/pkg");
        create_dir_symlink_or_junction(relative_target, &link_path).unwrap();

        assert!(
            symlink_points_to(&link_path, &target_dir),
            "relative symlink with `..` segments must match its cleaned absolute target"
        );
    }
}
