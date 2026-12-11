//! The workspace folders a spec reads ([`SandboxSpec::workspace_read_dirs`])
//! and what a folder withholds by name, which every backend shares.
//! Seatbelt denies these names by the shape of a path; the backends that
//! can't subtract from a grant leave them out of what
//! `workspace_reads` grants.

use crate::SandboxSpec;
use crate::secret_paths::SECRET_SUBPATH_DIRS;
use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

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
    /// Each folder's ancestor below which its names are checked, canonical,
    /// where that isn't the folder itself (see
    /// [`crate::WorkspaceReadDir::names_checked_below`]): the outermost a
    /// folder is given.
    pub(crate) names_checked_below: HashMap<PathBuf, PathBuf>,
}

impl WorkspaceFolders {
    pub(crate) fn of(spec: &SandboxSpec) -> Self {
        let mut names_checked_below: HashMap<PathBuf, PathBuf> = HashMap::new();
        let mut folders: Vec<PathBuf> = spec
            .workspace_read_dirs
            .iter()
            .filter_map(|folder| {
                let dir = std::fs::canonicalize(&folder.dir).ok()?;
                let below = canonical_or_given(&folder.names_checked_below);
                if read_root_is_withheld(&dir, &below) {
                    return None;
                }
                if below != dir && dir.starts_with(&below) {
                    names_checked_below
                        .entry(dir.clone())
                        .and_modify(|kept| {
                            if kept.starts_with(&below) {
                                *kept = below.clone();
                            }
                        })
                        .or_insert(below);
                }
                Some(dir)
            })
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
        Self {
            folders,
            excluded,
            names_checked_below,
        }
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

/// Whether the canonical folder `dir` is, or lies inside, a directory a
/// folder withholds by name (one of the secret catalog's, a `.git`, or
/// LPM's project state) below its ancestor `names_checked_below`. A folder
/// withholds names only below itself, so a folder granted whole must not be
/// one; names above where its tree starts are where the tree lives, not
/// what it holds. A folder `names_checked_below` isn't an ancestor of has
/// its whole path checked.
pub fn read_root_is_withheld(dir: &Path, names_checked_below: &Path) -> bool {
    let below = dir.strip_prefix(names_checked_below).unwrap_or(dir);
    let mut relative = PathBuf::with_capacity(below.as_os_str().len());
    for component in below.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        relative.push(name);
        if is_any(&folded(name), STATE_NAMES) || is_secret_dir(&relative) {
            return true;
        }
    }
    false
}

/// `name` folded as a filesystem that folds names resolves it, to compare
/// with `eq_ignore_ascii_case`.
pub(crate) fn folded(name: &OsStr) -> Cow<'_, [u8]> {
    match name.to_str() {
        Some(text) if !text.is_ascii() => {
            Cow::Owned(lpm_common::names::fold_name(text).as_bytes().to_vec())
        }
        _ => Cow::Borrowed(name.as_encoded_bytes()),
    }
}

pub(crate) fn is_any(folded_name: &[u8], names: &[&str]) -> bool {
    names
        .iter()
        .any(|candidate| folded_name.eq_ignore_ascii_case(candidate.as_bytes()))
}

/// Whether `relative`'s last components are those of `suffix`, compared as
/// a folding filesystem compares names.
pub(crate) fn ends_with_components(relative: &Path, suffix: &str) -> bool {
    let mut names = relative
        .components()
        .rev()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        });
    suffix.rsplit('/').all(|wanted| {
        names
            .next()
            .is_some_and(|name| folded(name).eq_ignore_ascii_case(wanted.as_bytes()))
    })
}

pub(crate) fn is_secret_dir(relative: &Path) -> bool {
    SECRET_SUBPATH_DIRS
        .iter()
        .any(|secret| ends_with_components(relative, secret))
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
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            source_read_dirs: Vec::new(),
            workspace_read_dirs: folders,
            unix_socket_connect_allow: Vec::new(),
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
            names_checked_below: root.join(dir),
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
