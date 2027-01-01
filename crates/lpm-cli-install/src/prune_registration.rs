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
    let mut importers = vec![project_dir.to_path_buf()];
    if let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir) {
        importers.push(workspace.root.clone());
        importers.extend(workspace.members.iter().map(|member| member.path.clone()));
    }
    importers.retain(|dir| dir.is_dir());
    importers.sort_unstable();
    importers.dedup();
    let dirs: Vec<&Path> = importers.iter().map(PathBuf::as_path).collect();
    required(known_projects::register_many(
        &LpmRoot::from_env()?.known_projects(),
        &dirs,
    ))?;
    registered.extend(importers);
    Ok(())
}

/// Record projects whose install is done or was up to date. A project with a
/// store of its own loses nothing to a prune, so only one that links into the
/// global store fails when it can't be recorded.
pub fn register_installed(lpm_root: &LpmRoot, project_dirs: &[&Path]) -> Result<(), LpmError> {
    let registered = register_missing(&lpm_root.known_projects(), project_dirs);
    if registered.is_err()
        && project_dirs
            .iter()
            .any(|dir| lpm_common::modules_yaml::installed_global_layout(dir).is_some())
    {
        return required(registered);
    }
    if let Err(error) = registered {
        tracing::debug!("failed to register in the known-projects registry: {error}");
    }
    Ok(())
}

fn register_missing(registry_path: &Path, project_dirs: &[&Path]) -> Result<(), LpmError> {
    let registry = known_projects::try_load(registry_path).unwrap_or_default();
    let known: std::collections::HashSet<&Path> = registry
        .projects
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    let missing: Vec<&Path> = project_dirs
        .iter()
        .copied()
        .filter(|dir| {
            // Most are recorded by the path they were found at.
            !known.contains(dir)
                && dir
                    .canonicalize()
                    .is_ok_and(|canonical| !known.contains(canonical.as_path()))
        })
        .collect();
    known_projects::register_many(registry_path, &missing).map(|_| ())
}

fn required<T>(registered: Result<T, LpmError>) -> Result<(), LpmError> {
    match registered {
        Ok(_) => Ok(()),
        // Nothing prunes a store that can't be written to.
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            Ok(())
        }
        Err(error) => Err(LpmError::Store(format!(
            "failed to record this project for `lpm cache prune`, which would delete its packages: {error}"
        ))),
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
