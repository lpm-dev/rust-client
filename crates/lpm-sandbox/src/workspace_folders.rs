//! The workspace folders a spec reads ([`SandboxSpec::workspace_read_dirs`])
//! and what a folder withholds by name, which every backend shares.
//! Seatbelt denies these names by the shape of a path; the backends that
//! can't subtract from a grant leave them out of what
//! `workspace_reads` grants.

use crate::SandboxSpec;
use std::path::{Path, PathBuf};

/// Git's own name: a directory, or the file of a linked worktree or a
/// submodule.
pub(crate) const GIT_NAME: &str = ".git";

/// Names withheld at any depth, whatever they name: git's own and LPM's
/// project state.
pub(crate) const STATE_NAMES: &[&str] = &[GIT_NAME, lpm_common::PROJECT_STATE_DIR];

/// Build caches no script needs from a dependency's folder, which can hold
/// trees too large to check: withheld at any depth, as nothing else goes by
/// these names.
pub(crate) const BUILD_CACHE_NAMES: &[&str] =
    &[".turbo", ".next", ".nuxt", ".svelte-kit", ".pnpm-store"];

/// Build caches withheld only at a folder's top: below it these name
/// ordinary source and output directories, such as `lib/target` or
/// `src/coverage`.
pub(crate) const TOP_LEVEL_BUILD_CACHE_NAMES: &[&str] = &["target", "coverage", ".cache", ".yarn"];

/// The spec's workspace folders and the nested projects they withhold.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkspaceFolders {
    /// The folders that exist, canonical, each before the folders inside
    /// it. A folder that doesn't resolve isn't granted at all.
    pub(crate) folders: Vec<PathBuf>,
    /// The nested projects any folder names, canonical where they exist.
    /// Every folder withholds those inside it, so a folder granted inside
    /// another withholds what the outer one does.
    pub(crate) excluded: Vec<PathBuf>,
}

impl WorkspaceFolders {
    pub(crate) fn of(spec: &SandboxSpec) -> Self {
        let mut folders: Vec<PathBuf> = spec
            .workspace_read_dirs
            .iter()
            .filter_map(|folder| std::fs::canonicalize(&folder.dir).ok())
            .collect();
        // Paths order by component, so a folder sorts before every path
        // inside it, and those follow it directly.
        folders.sort_unstable();
        folders.dedup();
        let mut excluded: Vec<PathBuf> = spec
            .workspace_read_dirs
            .iter()
            .flat_map(|folder| &folder.excluded)
            .map(|path| canonical_or_given(path))
            .collect();
        excluded.sort_unstable();
        excluded.dedup();
        Self { folders, excluded }
    }

    /// The excluded projects strictly inside `folder`.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn excluded_in<'a>(&'a self, folder: &'a Path) -> impl Iterator<Item = &'a Path> {
        self.excluded
            .iter()
            .map(PathBuf::as_path)
            .filter(move |path| *path != folder && path.starts_with(folder))
    }
}

pub(crate) fn canonical_or_given(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkspaceReadDir;

    fn spec_reading(folders: Vec<WorkspaceReadDir>) -> SandboxSpec {
        SandboxSpec {
            package_dir: PathBuf::from("/store/pkg"),
            project_dir: PathBuf::from("/project"),
            package_name: "pkg".into(),
            package_version: "1.0.0".into(),
            store_root: PathBuf::from("/store"),
            home_dir: PathBuf::from("/home/someone"),
            tmpdir: PathBuf::from("/tmp"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            workspace_read_dirs: folders,
            extra_write_dirs: Vec::new(),
        }
    }

    #[test]
    fn folders_come_before_the_folders_inside_them_once_each_with_every_exclusion() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for dir in ["packages/helper", "packages/helper-two", "packages/app"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let folder = |dir: &str, excluded: &[&str]| WorkspaceReadDir {
            dir: root.join(dir),
            excluded: excluded.iter().map(|path| root.join(path)).collect(),
        };

        let resolved = WorkspaceFolders::of(&spec_reading(vec![
            folder("packages/helper-two", &[]),
            folder("packages/helper", &["packages/helper/examples/demo"]),
            folder("", &["packages/app"]),
            folder("packages/helper", &[]),
            folder("gone", &[]),
        ]));

        assert_eq!(
            resolved.folders,
            vec![
                root.clone(),
                root.join("packages/helper"),
                root.join("packages/helper-two"),
            ]
        );
        assert_eq!(
            resolved.excluded_in(&root).collect::<Vec<_>>(),
            vec![
                root.join("packages/app"),
                root.join("packages/helper/examples/demo"),
            ]
        );
        assert_eq!(
            resolved
                .excluded_in(&root.join("packages/helper"))
                .collect::<Vec<_>>(),
            vec![root.join("packages/helper/examples/demo")]
        );
    }
}
