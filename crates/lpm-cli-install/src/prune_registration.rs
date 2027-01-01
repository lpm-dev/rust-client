//! Makes projects known to `lpm cache prune`, which deletes the packages in the
//! global store that no project it knows links to.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use lpm_common::{LpmError, LpmRoot, known_projects};

/// Record the project, and the workspace around it, before it links to packages
/// in the global store. The install holds the store lock while it links, so a
/// prune that waits for it then counts the project.
pub fn register_before_linking(project_dir: &Path) -> Result<(), LpmError> {
    static REGISTERED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());
    let mut registered = REGISTERED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if registered.contains(project_dir) {
        return Ok(());
    }
    let importers = workspace_around(project_dir);
    let dirs: Vec<&Path> = importers.iter().map(PathBuf::as_path).collect();
    required(known_projects::register_many(
        &LpmRoot::from_env()?.known_projects(),
        &dirs,
    ))?;
    registered.extend(importers);
    Ok(())
}

/// Record a project, and the workspace around it, before its installed packages
/// are taken for granted, if one that isn't recorded yet, as after it moved,
/// links into the global store. Returns whether that happened just now: a prune
/// that is running may have missed it, so what was checked before must be checked
/// again once that is over.
pub fn register_before_use(project_dir: &Path) -> Result<bool, LpmError> {
    // Only at a root may there be importers that the command doesn't name, so
    // elsewhere a project that is recorded needs no look at its workspace.
    let registry_path = LpmRoot::from_env()?.known_projects();
    if !may_be_workspace_root(project_dir) && was_recorded(&registry_path, project_dir) {
        return Ok(false);
    }
    register_importers_before_use(&workspace_around(project_dir))
}

/// Whether the registry had the project when this process first asked. An install
/// asks for each member it links, and only a project that is gone is forgotten.
fn was_recorded(registry_path: &Path, project_dir: &Path) -> bool {
    static RECORDED: std::sync::Mutex<Option<(PathBuf, BTreeSet<PathBuf>)>> =
        std::sync::Mutex::new(None);
    let mut recorded = RECORDED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if recorded
        .as_ref()
        .is_none_or(|(path, _)| path != registry_path)
    {
        let registry = known_projects::try_load(registry_path).unwrap_or_default();
        let paths = registry.projects.into_iter().map(|entry| entry.path);
        *recorded = Some((registry_path.to_path_buf(), paths.collect()));
    }
    recorded.as_ref().is_some_and(|(_, paths)| {
        paths.contains(project_dir)
            || project_dir
                .canonicalize()
                .is_ok_and(|canonical| paths.contains(&canonical))
    })
}

fn may_be_workspace_root(dir: &Path) -> bool {
    dir.join("pnpm-workspace.yaml").is_file()
        || lpm_common::read_text_file_capped(
            &dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .is_ok_and(|manifest| manifest.contains("\"workspaces\""))
}

/// [`register_before_use`] for importers that are known already.
pub fn register_importers_before_use(importers: &[PathBuf]) -> Result<bool, LpmError> {
    let registry_path = LpmRoot::from_env()?.known_projects();
    let dirs: Vec<&Path> = importers.iter().map(PathBuf::as_path).collect();
    let missing = unknown(&registry_path, &dirs);
    if !missing
        .iter()
        .any(|dir| lpm_common::modules_yaml::may_link_into_global_store(dir))
    {
        return Ok(false);
    }
    required(known_projects::register_many(&registry_path, &missing))?;
    Ok(unknown(&registry_path, &missing).is_empty())
}

/// Record a project whose scripts are about to run, and the workspace around it,
/// if it links into the global store. A command that only runs a script does
/// without when that fails or takes long: what was installed lately stays anyway.
pub fn register_before_run(project_dir: &Path) {
    const WAIT: std::time::Duration = std::time::Duration::from_millis(200);
    if !lpm_common::modules_yaml::may_link_into_global_store(project_dir) {
        return;
    }
    let registered = LpmRoot::from_env().and_then(|root| {
        let registry_path = root.known_projects();
        if was_recorded(&registry_path, project_dir) {
            return Ok(Some(Vec::new()));
        }
        let importers = workspace_around(project_dir);
        let dirs: Vec<&Path> = importers.iter().map(PathBuf::as_path).collect();
        known_projects::register_many_within(&registry_path, &unknown(&registry_path, &dirs), WAIT)
    });
    match registered {
        Ok(Some(_)) => {}
        Ok(None) => tracing::debug!("the registry of projects is locked; left it as it is"),
        Err(error) => tracing::debug!("failed to record the project for cache prune: {error}"),
    }
}

/// Wait until a `lpm cache prune` that is running is done.
pub fn wait_for_running_prune() -> Result<(), LpmError> {
    lpm_common::with_shared_lock_readonly_fallback(LpmRoot::from_env()?.store_lock(), || Ok(()))
}

/// The project, and every importer of the workspace it is in.
fn workspace_around(project_dir: &Path) -> Vec<PathBuf> {
    let mut importers = vec![project_dir.to_path_buf()];
    if let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir) {
        importers.push(workspace.root.clone());
        importers.extend(workspace.members.iter().map(|member| member.path.clone()));
    }
    importers.retain(|dir| dir.is_dir());
    importers.sort_unstable();
    importers.dedup();
    importers
}

/// Record projects whose install is done or was up to date. A project with a
/// store of its own loses nothing to a prune, so only one that links into the
/// global store fails when it can't be recorded.
pub fn register_installed(lpm_root: &LpmRoot, project_dirs: &[&Path]) -> Result<(), LpmError> {
    let registered = register_missing(&lpm_root.known_projects(), project_dirs);
    if registered.is_err()
        && project_dirs
            .iter()
            .any(|dir| lpm_common::modules_yaml::may_link_into_global_store(dir))
    {
        return required(registered);
    }
    if let Err(error) = registered {
        tracing::debug!("failed to register in the known-projects registry: {error}");
    }
    Ok(())
}

fn register_missing(registry_path: &Path, project_dirs: &[&Path]) -> Result<(), LpmError> {
    let missing = unknown(registry_path, project_dirs);
    known_projects::register_many(registry_path, &missing).map(|_| ())
}

/// The `project_dirs` that the registry doesn't have.
fn unknown<'a>(registry_path: &Path, project_dirs: &[&'a Path]) -> Vec<&'a Path> {
    let registry = known_projects::try_load(registry_path).unwrap_or_default();
    let known: std::collections::HashSet<&Path> = registry
        .projects
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    project_dirs
        .iter()
        .copied()
        .filter(|dir| {
            // Most are recorded by the path they were found at.
            !known.contains(dir)
                && dir
                    .canonicalize()
                    .is_ok_and(|canonical| !known.contains(canonical.as_path()))
        })
        .collect()
}

fn required<T>(registered: Result<T, LpmError>) -> Result<(), LpmError> {
    match registered {
        Ok(_) => Ok(()),
        // Nothing prunes a store that can't be written to.
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            Ok(())
        }
        Err(error) => {
            let registry = LpmRoot::from_env()?.known_projects();
            Err(LpmError::Config(format!(
                "failed to record this project for `lpm cache prune`, which would delete its packages: {error}. \
                 If {} is damaged, delete it and run the command again",
                registry.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn registration_writes_only_projects_it_does_not_know_yet() {
        let temp = tempfile::tempdir().unwrap();
        let registry_path = temp.path().join("known-projects.json");
        let root = temp.path().join("ws");
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();

        let canon_root = std::fs::canonicalize(&root).unwrap();
        let canon_a = std::fs::canonicalize(&pkg_a).unwrap();
        let canon_b = std::fs::canonicalize(&pkg_b).unwrap();

        super::register_missing(&registry_path, &[&canon_root, &canon_a, &canon_a]).unwrap();
        let first = lpm_common::known_projects::try_load(&registry_path).unwrap();
        let first_paths: Vec<_> = first.projects.iter().map(|e| e.path.clone()).collect();
        assert_eq!(first_paths.len(), 2);
        assert!(first_paths.contains(&canon_root));
        assert!(first_paths.contains(&canon_a));

        // Re-running with already-registered canonical paths must be a no-op.
        let before_bytes = std::fs::read(&registry_path).unwrap();
        super::register_missing(&registry_path, &[&canon_root, &canon_a]).unwrap();
        assert_eq!(std::fs::read(&registry_path).unwrap(), before_bytes);

        // Adding one new target registers only the missing entry while keeping existing ones.
        super::register_missing(&registry_path, &[&canon_root, &canon_a, &pkg_b]).unwrap();
        let second = lpm_common::known_projects::try_load(&registry_path).unwrap();
        let second_paths: Vec<_> = second.projects.iter().map(|e| e.path.clone()).collect();
        assert_eq!(second_paths.len(), 3);
        assert!(second_paths.contains(&canon_root));
        assert!(second_paths.contains(&canon_a));
        assert!(second_paths.contains(&canon_b));
    }
}
