//! What a lifecycle script may read of the workspace folders its
//! dependencies link to ([`SandboxSpec::workspace_read_dirs`]): each
//! folder's own files, never the secret catalog's files and directories at
//! any depth (matched as a folding filesystem resolves names: without
//! regard to ASCII case), a `.git`, LPM's own project state, build caches,
//! or the workspace projects nested inside it that the script doesn't read.
//!
//! One walk of each folder finds what is withheld. A backend that can
//! subtract (Seatbelt) grants the folders and denies what is withheld; one
//! that can't (Landlock, the AppContainer DACLs) grants exactly the readable
//! paths: a directory holding nothing withheld whole, one that holds
//! something entry by entry. What the walk can't check (an entry it can't
//! read, one that vanishes, a tree too deep or too large) is withheld, never
//! granted, and never fails the run.

use crate::SandboxSpec;
use crate::secret_paths::{SECRET_FILE_EXTENSIONS, SECRET_LITERAL_PATHS, SECRET_SUBPATH_DIRS};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// How deep a workspace folder is walked; deeper trees are withheld.
const MAX_DEPTH: usize = 64;
/// How many entries the walk of one script's workspace folders visits; what
/// it hasn't visited when they run out is withheld.
const MAX_ENTRIES: usize = 200_000;

/// Directories no script needs from a dependency's folder that can hold
/// trees too large to check: withheld without a walk.
const BUILD_CACHE_DIRS: &[&str] = &[
    "target",
    ".turbo",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".yarn",
    ".pnpm-store",
    ".cache",
    "coverage",
];

/// What the walk of a spec's workspace folders found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkspaceReads {
    /// The folders, canonical, that exist.
    pub(crate) folders: Vec<PathBuf>,
    /// What a backend that can't subtract grants: directories holding
    /// nothing withheld, and the readable entries of directories that do.
    pub(crate) readable: Vec<PathBuf>,
    /// The directories granted entry by entry, which a script may list.
    pub(crate) split_dirs: Vec<PathBuf>,
    /// The withheld entries, files and directories.
    pub(crate) withheld: Vec<PathBuf>,
}

/// The walk of the spec's workspace folders, done once per set of inputs in
/// a process: the scripts of one rebuild share their folders.
pub(crate) fn workspace_reads(spec: &SandboxSpec) -> Arc<WorkspaceReads> {
    if spec.workspace_read_dirs.is_empty() {
        return Arc::default();
    }
    type Key = (Vec<crate::WorkspaceReadDir>, Vec<PathBuf>);
    static WALKS: std::sync::LazyLock<Mutex<HashMap<Key, Arc<WorkspaceReads>>>> =
        std::sync::LazyLock::new(Default::default);
    let key = (
        spec.workspace_read_dirs.clone(),
        spec.secret_read_allow.clone(),
    );
    if let Some(found) = WALKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
    {
        return Arc::clone(found);
    }
    let reads = Arc::new(walk_workspace_folders(spec));
    WALKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, Arc::clone(&reads));
    reads
}

fn canonical_or_given(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn walk_workspace_folders(spec: &SandboxSpec) -> WorkspaceReads {
    let mut walk = Walk {
        allowed: spec
            .secret_read_allow
            .iter()
            .map(|path| canonical_or_given(path))
            .collect(),
        excluded: HashSet::new(),
        budget: MAX_ENTRIES,
        reads: WorkspaceReads::default(),
    };
    for folder in &spec.workspace_read_dirs {
        // A folder that doesn't resolve isn't granted at all.
        let Ok(dir) = std::fs::canonicalize(&folder.dir) else {
            continue;
        };
        walk.excluded = folder
            .excluded
            .iter()
            .map(|path| canonical_or_given(path))
            .collect();
        match walk.readable_under(&dir, Path::new(""), 0) {
            Readable::Whole => walk.reads.readable.push(dir.clone()),
            Readable::Parts(parts) => walk.reads.readable.extend(parts),
            Readable::Withheld => walk.reads.withheld.push(dir.clone()),
        }
        walk.reads.folders.push(dir);
    }
    let reads = &mut walk.reads;
    for paths in [
        &mut reads.folders,
        &mut reads.readable,
        &mut reads.split_dirs,
        &mut reads.withheld,
    ] {
        paths.sort_unstable();
        paths.dedup();
    }
    walk.reads
}

enum Readable {
    /// Nothing under the directory is withheld.
    Whole,
    /// The directory's readable entries; it holds something withheld.
    Parts(Vec<PathBuf>),
    /// The directory couldn't be checked.
    Withheld,
}

struct Walk {
    allowed: HashSet<PathBuf>,
    excluded: HashSet<PathBuf>,
    budget: usize,
    reads: WorkspaceReads,
}

impl Walk {
    /// What of `dir`, at `relative` below its workspace folder, may be read.
    fn readable_under(&mut self, dir: &Path, relative: &Path, depth: usize) -> Readable {
        if depth > MAX_DEPTH || self.budget == 0 {
            return Readable::Withheld;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Readable::Withheld;
        };
        let mut parts = Vec::new();
        let mut withheld = false;
        for entry in entries {
            // An entry the walk can't name, or one it has no budget left to
            // visit, withholds the whole directory: a backend that grants
            // the folder and denies what is withheld must deny it too.
            let Ok(entry) = entry else {
                return Readable::Withheld;
            };
            if self.budget == 0 {
                return Readable::Withheld;
            }
            self.budget -= 1;
            let path = entry.path();
            let name = entry.file_name();
            let relative = relative.join(&name);
            let withhold = |reads: &mut WorkspaceReads, path: PathBuf| reads.withheld.push(path);
            let Ok(metadata) = entry.metadata() else {
                withheld = true;
                withhold(&mut self.reads, path);
                continue;
            };
            if self.excluded.contains(&path) || !name_is_portable(&name) {
                withheld = true;
                withhold(&mut self.reads, path);
                continue;
            }
            // A link's target is granted, or not, on its own; inside a
            // directory granted entry by entry it isn't granted at all.
            // Only a name surrogate is a link: any other reparse point is
            // the entry itself.
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                if name_is_any(&name, &[".git"])
                    || lpm_common::is_project_state_name(&name)
                    || name_is_any(&name, BUILD_CACHE_DIRS)
                    || is_secret_dir(&relative)
                {
                    withheld = true;
                    withhold(&mut self.reads, path);
                    continue;
                }
                // Installed packages, and links to the store and to other
                // workspace folders, which are granted on their own.
                if name == "node_modules" {
                    parts.push(path);
                    continue;
                }
                match self.readable_under(&path, &relative, depth + 1) {
                    Readable::Whole => parts.push(path),
                    Readable::Parts(inner) => {
                        withheld = true;
                        parts.extend(inner);
                    }
                    Readable::Withheld => {
                        withheld = true;
                        withhold(&mut self.reads, path);
                    }
                }
            } else if metadata.is_file() {
                if is_secret_file(&name, &relative) && !self.allowed.contains(&path) {
                    withheld = true;
                    withhold(&mut self.reads, path);
                } else {
                    parts.push(path);
                }
            } else {
                withheld = true;
                withhold(&mut self.reads, path);
            }
        }
        if withheld {
            self.reads.split_dirs.push(dir.to_path_buf());
            Readable::Parts(parts)
        } else {
            Readable::Whole
        }
    }
}

/// Whether `name` can be passed on to every backend as it is: on Windows a
/// path the helper reads back as text must be valid Unicode.
fn name_is_portable(name: &OsStr) -> bool {
    !cfg!(windows) || name.to_str().is_some()
}

/// `name` folded as a filesystem that folds names resolves it.
fn folded(name: &OsStr) -> std::borrow::Cow<'_, [u8]> {
    match name.to_str() {
        Some(text) if !text.is_ascii() => {
            std::borrow::Cow::Owned(lpm_common::names::fold_name(text).as_bytes().to_vec())
        }
        _ => std::borrow::Cow::Borrowed(name.as_encoded_bytes()),
    }
}

fn name_is_any(name: &OsStr, names: &[&str]) -> bool {
    let name = folded(name);
    names
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate.as_bytes()))
}

/// Whether `relative`'s last components are those of `suffix`, compared as
/// a folding filesystem compares names.
fn ends_with_components(relative: &Path, suffix: &str) -> bool {
    let wanted: Vec<&str> = suffix.split('/').collect();
    let components: Vec<&OsStr> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    components.len() >= wanted.len()
        && components[components.len() - wanted.len()..]
            .iter()
            .zip(&wanted)
            .all(|(name, wanted)| name_is_any(name, &[wanted]))
}

fn is_secret_dir(relative: &Path) -> bool {
    SECRET_SUBPATH_DIRS
        .iter()
        .any(|secret| ends_with_components(relative, secret))
}

fn is_secret_file(name: &OsStr, relative: &Path) -> bool {
    let folded_name = folded(name);
    SECRET_LITERAL_PATHS.iter().any(|secret| {
        if secret.contains('/') {
            ends_with_components(relative, secret)
        } else {
            folded_name.eq_ignore_ascii_case(secret.as_bytes())
        }
    }) || SECRET_FILE_EXTENSIONS.iter().any(|extension| {
        let extension = extension.as_bytes();
        folded_name.len() > extension.len()
            && folded_name[folded_name.len() - extension.len()..].eq_ignore_ascii_case(extension)
    })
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

    /// A fresh folder, canonical, as the walk reports paths.
    fn temp_folder() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        (temp, root)
    }

    fn walk(folders: Vec<WorkspaceReadDir>) -> WorkspaceReads {
        walk_workspace_folders(&spec_reading(folders, Vec::new()))
    }

    fn readable(reads: &WorkspaceReads, path: &Path) -> bool {
        reads
            .readable
            .iter()
            .any(|granted| path.starts_with(granted))
    }

    #[test]
    fn a_folder_without_withheld_files_is_read_whole() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        write(&root, "src/lib.js");

        let reads = walk(vec![folder(&root)]);

        assert_eq!(reads.readable, vec![root.clone()]);
        assert!(reads.withheld.is_empty() && reads.split_dirs.is_empty());
        assert_eq!(reads.folders, vec![root]);
    }

    #[test]
    fn secret_files_at_any_depth_git_state_caches_and_secret_dirs_are_withheld() {
        let (_temp, root) = temp_folder();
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
            ".lpm/env-sync.json",
            "target/debug/huge.bin",
            "tools/.config/gcloud/credentials.db",
            "tools/.aws/credentials",
            "tools/build.js",
            "secrets/token",
        ] {
            write(&root, file);
        }

        let reads = walk(vec![folder(&root)]);

        for kept in [
            "index.js",
            "config/app.json",
            "deploy/run.sh",
            "nested/a/b/c/d/e/keep.js",
            "tools/build.js",
        ] {
            assert!(
                readable(&reads, &root.join(kept)),
                "{kept} stays readable: {reads:?}"
            );
        }
        for withheld in [
            ".env",
            "config/.env.production",
            "deploy/certs/server.pem",
            "nested/a/b/c/d/e/.npmrc",
            ".git/config",
            ".git/objects/ab/cdef",
            ".lpm/env-sync.json",
            "target/debug/huge.bin",
            "tools/.config/gcloud/credentials.db",
            "tools/.aws/credentials",
            "secrets/token",
        ] {
            let path = root.join(withheld);
            assert!(
                !readable(&reads, &path),
                "{withheld} isn't granted: {reads:?}"
            );
            assert!(
                reads.withheld.iter().any(|entry| path.starts_with(entry)),
                "{withheld} is named withheld, so a backend can deny it: {reads:?}"
            );
        }
        assert!(reads.split_dirs.contains(&root));
        assert!(reads.split_dirs.contains(&root.join("config")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_file_whose_name_is_not_utf8_is_withheld() {
        use std::os::unix::ffi::OsStrExt;
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        let secret = root.join(std::ffi::OsStr::from_bytes(b"cert\xff.pem"));
        fs::write(&secret, "x").unwrap();

        let reads = walk(vec![folder(&root)]);

        assert!(!readable(&reads, &secret));
        assert!(readable(&reads, &root.join("index.js")));
    }

    #[test]
    fn secret_names_match_without_regard_to_case() {
        let (_temp, root) = temp_folder();
        for file in [
            "index.js",
            ".ENV",
            ".Npmrc",
            "deploy/server.PEM",
            "Secrets/token",
            ".GIT/config",
            ".LPM/backup/state.json",
            "tools/.Config/GCloud/credentials.db",
        ] {
            write(&root, file);
        }

        let reads = walk(vec![folder(&root)]);

        assert_eq!(reads.readable, vec![root.join("index.js")], "{reads:?}");
    }

    #[test]
    fn nested_projects_the_script_does_not_read_are_withheld() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        write(&root, "packages/billing/index.js");
        write(&root, "packages/app/private.js");
        write(&root, "packages/helper/index.js");

        let reads = walk(vec![WorkspaceReadDir {
            dir: root.clone(),
            excluded: vec![root.join("packages/billing"), root.join("packages/app")],
        }]);

        assert!(reads.readable.contains(&root.join("index.js")));
        assert!(reads.readable.contains(&root.join("packages/helper")));
        assert!(
            !readable(&reads, &root.join("packages/billing/index.js"))
                && !readable(&reads, &root.join("packages/app/private.js")),
            "{reads:?}"
        );
        assert!(reads.withheld.contains(&root.join("packages/billing")));
    }

    #[test]
    fn an_approved_secret_file_stays_readable() {
        let (_temp, root) = temp_folder();
        write(&root, ".env");
        write(&root, "index.js");

        let reads =
            walk_workspace_folders(&spec_reading(vec![folder(&root)], vec![root.join(".env")]));

        assert_eq!(reads.readable, vec![root]);
    }

    #[cfg(unix)]
    #[test]
    fn links_inside_a_split_directory_are_not_granted() {
        let (_temp, root) = temp_folder();
        let outside = tempfile::tempdir().unwrap();
        write(&root, ".env");
        write(&root, "index.js");
        std::os::unix::fs::symlink(outside.path(), root.join("elsewhere")).unwrap();

        let reads = walk(vec![folder(&root)]);

        assert_eq!(reads.readable, vec![root.join("index.js")]);
    }

    #[test]
    fn installed_packages_are_granted_without_a_walk() {
        let (_temp, root) = temp_folder();
        write(&root, ".env");
        write(&root, "node_modules/dep/.npmrc");

        let reads = walk(vec![folder(&root)]);

        assert_eq!(reads.readable, vec![root.join("node_modules")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_the_walk_cannot_read_is_withheld_and_the_rest_granted() {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        write(&root, "data/pg/base");
        fs::set_permissions(root.join("data/pg"), fs::Permissions::from_mode(0o000)).unwrap();

        let reads = walk(vec![folder(&root)]);
        fs::set_permissions(root.join("data/pg"), fs::Permissions::from_mode(0o755)).unwrap();

        assert!(reads.readable.contains(&root.join("index.js")), "{reads:?}");
        assert!(reads.withheld.contains(&root.join("data/pg")), "{reads:?}");
    }

    #[test]
    fn a_folder_that_does_not_exist_grants_nothing() {
        let (_temp, root) = temp_folder();

        let reads = walk(vec![folder(&root.join("gone"))]);

        assert_eq!(reads, WorkspaceReads::default());
    }

    #[test]
    fn a_tree_past_the_entry_budget_is_withheld_rather_than_refusing_the_run() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        let mut walk = Walk {
            allowed: HashSet::new(),
            excluded: HashSet::new(),
            budget: 0,
            reads: WorkspaceReads::default(),
        };

        assert!(matches!(
            walk.readable_under(&root, Path::new(""), 0),
            Readable::Withheld
        ));
    }
}
