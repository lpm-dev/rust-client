//! What a lifecycle script may read of the workspace folders its
//! dependencies link to ([`SandboxSpec::workspace_read_dirs`]): each
//! folder's own files, without the secret catalog's files and directories
//! at any depth, any `.git`, or the workspace projects nested inside it
//! that the script doesn't read. Every backend grants exactly these paths,
//! so none needs to subtract from a broader grant: a directory holding
//! nothing withheld is granted whole, one that holds something is granted
//! entry by entry.

use crate::secret_paths::{SECRET_FILE_EXTENSIONS, SECRET_LITERAL_PATHS, SECRET_SUBPATH_DIRS};
use crate::{SandboxError, SandboxSpec};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// How deep a workspace folder is walked.
const MAX_DEPTH: usize = 64;
/// How many entries the walk of one script's workspace folders visits.
const MAX_ENTRIES: usize = 200_000;

/// The paths of the spec's workspace folders the script may read. A folder
/// too deep or too large to check refuses the run rather than granting what
/// it couldn't check.
pub(crate) fn readable_workspace_paths(spec: &SandboxSpec) -> Result<Vec<PathBuf>, SandboxError> {
    let mut paths = Vec::new();
    if spec.workspace_read_dirs.is_empty() {
        return Ok(paths);
    }
    let allowed: HashSet<&Path> = spec
        .secret_read_allow
        .iter()
        .map(PathBuf::as_path)
        .collect();
    let mut walk = Walk {
        allowed,
        excluded: HashSet::new(),
        budget: MAX_ENTRIES,
    };
    for folder in &spec.workspace_read_dirs {
        walk.excluded = folder.excluded.iter().map(PathBuf::as_path).collect();
        match walk.readable_under(&folder.dir, Path::new(""), 0)? {
            Readable::Whole => paths.push(folder.dir.clone()),
            Readable::Parts(parts) => paths.extend(parts),
        }
    }
    paths.sort_unstable();
    paths.dedup();
    Ok(paths)
}

enum Readable {
    /// Nothing under the directory is withheld.
    Whole,
    /// The directory's readable entries.
    Parts(Vec<PathBuf>),
}

struct Walk<'a> {
    allowed: HashSet<&'a Path>,
    excluded: HashSet<&'a Path>,
    budget: usize,
}

impl Walk<'_> {
    /// What of `dir`, at `relative` below its workspace folder, may be read.
    fn readable_under(
        &mut self,
        dir: &Path,
        relative: &Path,
        depth: usize,
    ) -> Result<Readable, SandboxError> {
        if depth > MAX_DEPTH {
            return Err(too_large(
                dir,
                "is nested too deeply to check for secret files",
            ));
        }
        let entries = std::fs::read_dir(dir).map_err(|error| SandboxError::InvalidSpec {
            reason: format!("cannot read workspace folder {}: {error}", dir.display()),
        })?;
        let mut parts = Vec::new();
        let mut withheld = false;
        for entry in entries {
            let entry = entry.map_err(|error| SandboxError::InvalidSpec {
                reason: format!("cannot read workspace folder {}: {error}", dir.display()),
            })?;
            self.budget = self.budget.checked_sub(1).ok_or_else(|| {
                too_large(dir, "holds too many entries to check for secret files")
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let relative = relative.join(&name);
            let metadata = entry
                .metadata()
                .map_err(|error| SandboxError::InvalidSpec {
                    reason: format!("cannot inspect {}: {error}", path.display()),
                })?;
            if self.excluded.contains(path.as_path()) {
                withheld = true;
                continue;
            }
            // A link's target is granted, or not, on its own; inside a
            // directory granted entry by entry it isn't granted at all.
            if lpm_common::is_symlink_or_junction(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                if name == ".git" || is_secret_dir(&relative) {
                    withheld = true;
                    continue;
                }
                // Installed packages, and links to the store and to other
                // workspace folders, which are granted on their own.
                if name == "node_modules" {
                    parts.push(path);
                    continue;
                }
                match self.readable_under(&path, &relative, depth + 1)? {
                    Readable::Whole => parts.push(path),
                    Readable::Parts(inner) => {
                        withheld = true;
                        parts.extend(inner);
                    }
                }
            } else if metadata.is_file() {
                if is_secret_file(&name, &relative) && !self.allowed.contains(path.as_path()) {
                    withheld = true;
                } else {
                    parts.push(path);
                }
            } else {
                withheld = true;
            }
        }
        Ok(if withheld {
            Readable::Parts(parts)
        } else {
            Readable::Whole
        })
    }
}

fn is_secret_dir(relative: &Path) -> bool {
    SECRET_SUBPATH_DIRS
        .iter()
        .any(|secret| relative.ends_with(secret))
}

fn is_secret_file(name: &OsStr, relative: &Path) -> bool {
    let Some(name_str) = name.to_str() else {
        return false;
    };
    SECRET_LITERAL_PATHS.iter().any(|secret| {
        if secret.contains('/') {
            relative.ends_with(secret)
        } else {
            name_str == *secret
        }
    }) || SECRET_FILE_EXTENSIONS
        .iter()
        .any(|extension| name_str.len() > extension.len() && name_str.ends_with(extension))
}

fn too_large(dir: &Path, problem: &str) -> SandboxError {
    SandboxError::InvalidSpec {
        reason: format!(
            "workspace folder {} {problem}; the lifecycle script can't be given it",
            dir.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkspaceReadDir;
    use std::fs;

    fn spec_reading(folders: Vec<WorkspaceReadDir>, allow: Vec<PathBuf>) -> SandboxSpec {
        SandboxSpec {
            package_dir: PathBuf::from("/store/pkg"),
            project_dir: PathBuf::from("/project"),
            package_name: "pkg".into(),
            package_version: "1.0.0".into(),
            store_root: PathBuf::from("/store"),
            home_dir: PathBuf::from("/home/someone"),
            tmpdir: PathBuf::from("/tmp"),
            read_project_full: false,
            secret_read_allow: allow,
            dependency_read_dirs: Vec::new(),
            workspace_read_dirs: folders,
            extra_write_dirs: Vec::new(),
        }
    }

    fn write(root: &Path, relative: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "x").unwrap();
    }

    fn folder(dir: &Path) -> WorkspaceReadDir {
        WorkspaceReadDir {
            dir: dir.to_path_buf(),
            excluded: Vec::new(),
        }
    }

    #[test]
    fn a_folder_without_withheld_files_is_read_whole() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), "index.js");
        write(temp.path(), "src/lib.js");

        let paths =
            readable_workspace_paths(&spec_reading(vec![folder(temp.path())], vec![])).unwrap();

        assert_eq!(paths, vec![temp.path().to_path_buf()]);
    }

    #[test]
    fn secret_files_at_any_depth_git_and_secret_dirs_are_withheld() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for file in [
            "index.js",
            ".env",
            "config/.env.production",
            "config/app.json",
            "deploy/certs/server.pem",
            "deploy/run.sh",
            "nested/a/b/c/d/e/.npmrc",
            "nested/a/b/c/d/e/keep.js",
            ".git/config",
            ".git/objects/ab/cdef",
            "tools/.config/gcloud/credentials.db",
            "tools/.aws/credentials",
            "tools/build.js",
            "secrets/token",
        ] {
            write(root, file);
        }

        let paths = readable_workspace_paths(&spec_reading(vec![folder(root)], vec![])).unwrap();

        let readable = |relative: &str| {
            paths
                .iter()
                .any(|path| root.join(relative).starts_with(path))
        };
        for kept in [
            "index.js",
            "config/app.json",
            "deploy/run.sh",
            "nested/a/b/c/d/e/keep.js",
            "tools/build.js",
        ] {
            assert!(readable(kept), "{kept} stays readable: {paths:?}");
        }
        for withheld in [
            ".env",
            "config/.env.production",
            "deploy/certs/server.pem",
            "nested/a/b/c/d/e/.npmrc",
            ".git/config",
            ".git/objects/ab/cdef",
            "tools/.config/gcloud/credentials.db",
            "tools/.aws/credentials",
            "secrets/token",
        ] {
            assert!(!readable(withheld), "{withheld} is withheld: {paths:?}");
        }
    }

    #[test]
    fn nested_projects_the_script_does_not_read_are_withheld() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "index.js");
        write(root, "packages/billing/index.js");
        write(root, "packages/app/private.js");
        write(root, "packages/helper/index.js");
        let spec = spec_reading(
            vec![WorkspaceReadDir {
                dir: root.to_path_buf(),
                excluded: vec![root.join("packages/billing"), root.join("packages/app")],
            }],
            vec![],
        );

        let paths = readable_workspace_paths(&spec).unwrap();

        assert!(paths.contains(&root.join("index.js")));
        assert!(paths.contains(&root.join("packages/helper")));
        assert!(
            !paths
                .iter()
                .any(|path| path.starts_with(root.join("packages/billing"))
                    || path.starts_with(root.join("packages/app"))
                    || *path == root.join("packages")
                    || *path == root.to_path_buf()),
            "{paths:?}"
        );
    }

    #[test]
    fn an_approved_secret_file_stays_readable() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), ".env");
        write(temp.path(), "index.js");

        let paths = readable_workspace_paths(&spec_reading(
            vec![folder(temp.path())],
            vec![temp.path().join(".env")],
        ))
        .unwrap();

        assert_eq!(paths, vec![temp.path().to_path_buf()]);
    }

    #[cfg(unix)]
    #[test]
    fn links_inside_a_split_directory_are_not_granted() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write(temp.path(), ".env");
        write(temp.path(), "index.js");
        std::os::unix::fs::symlink(outside.path(), temp.path().join("elsewhere")).unwrap();

        let paths =
            readable_workspace_paths(&spec_reading(vec![folder(temp.path())], vec![])).unwrap();

        assert_eq!(paths, vec![temp.path().join("index.js")]);
    }

    #[test]
    fn installed_packages_are_granted_without_a_walk() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), ".env");
        write(temp.path(), "node_modules/dep/.npmrc");

        let paths =
            readable_workspace_paths(&spec_reading(vec![folder(temp.path())], vec![])).unwrap();

        assert_eq!(paths, vec![temp.path().join("node_modules")]);
    }
}
