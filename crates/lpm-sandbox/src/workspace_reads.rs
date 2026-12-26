//! What a lifecycle script may read of the workspace folders its
//! dependencies link to ([`SandboxSpec::workspace_read_dirs`]), for the
//! backends that can't subtract from a grant (Landlock, the AppContainer
//! DACLs): each folder's own files, never the secret catalog's files and
//! directories at any depth (matched as a folding filesystem resolves
//! names: without regard to ASCII case), what a folder withholds by name
//! ([`crate::workspace_folders`]), or the workspace projects nested inside
//! it that the script doesn't read.
//!
//! Every launch walks its folders afresh: a hook of an earlier script may
//! have added files since. A directory holding nothing withheld is granted
//! whole, one that holds something entry by entry. What the walk can't
//! check (an entry it can't read, one that vanishes, a tree too deep or too
//! large) is withheld, never granted, and never fails the run.

use crate::SandboxSpec;
use crate::secret_paths::{SECRET_FILE_EXTENSIONS, SECRET_LITERAL_PATHS};
use crate::workspace_folders::{
    BUILD_CACHE_NAMES, GIT_NAME, STATE_NAMES, TOP_LEVEL_BUILD_CACHE_NAMES, WorkspaceFolders,
    canonical_or_given, ends_with_components, folded, is_any, is_secret_dir,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// How deep a workspace folder is walked; deeper trees are withheld.
const MAX_DEPTH: usize = 64;
/// How many entries the walk of one workspace folder visits; what it
/// hasn't visited when they run out is withheld.
const MAX_ENTRIES: usize = 200_000;

/// What the walk of a spec's workspace folders found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkspaceReads {
    /// What a backend that can't subtract grants: directories holding
    /// nothing withheld, and the readable entries of directories that do.
    pub(crate) readable: Vec<PathBuf>,
    /// The directories granted entry by entry, which a script may list.
    pub(crate) split_dirs: Vec<SplitDir>,
    /// The withheld entries, files and directories: the outermost of what
    /// is withheld, not what lies inside them.
    pub(crate) withheld: Vec<PathBuf>,
}

/// A directory granted entry by entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SplitDir {
    pub(crate) path: PathBuf,
    /// Whether a directory somewhere below it is withheld, or may be: a
    /// grant to list it that reaches the directories below, as Landlock's
    /// does, would show the names inside that one.
    pub(crate) holds_withheld_dir: bool,
}

/// The walk of the spec's workspace folders.
pub(crate) fn workspace_reads(spec: &SandboxSpec) -> WorkspaceReads {
    if spec.workspace_read_dirs.is_empty() {
        return WorkspaceReads::default();
    }
    walk_workspace_folders(spec, MAX_ENTRIES)
}

/// The walk, with `budget` entries for each folder: one large folder
/// doesn't take the entries of the others.
fn walk_workspace_folders(spec: &SandboxSpec, budget: usize) -> WorkspaceReads {
    let WorkspaceFolders {
        folders,
        excluded,
        names_checked_below,
    } = WorkspaceFolders::of(spec);
    let mut walk = Walk {
        allowed: spec
            .secret_read_allow
            .iter()
            .map(|path| canonical_or_given(path))
            .collect(),
        excluded: excluded.into_iter().collect(),
        folders: folders.iter().cloned().collect(),
        names_checked_below,
        folder_budget: budget,
        budget,
        cut: false,
        entered: Vec::new(),
        reads: WorkspaceReads::default(),
    };
    for folder in &folders {
        // A folder inside one walked before was walked with it, by its own
        // rules.
        if walk.entered.contains(folder) {
            continue;
        }
        match walk.readable_in_folder(folder) {
            Readable::Whole => walk.reads.readable.push(folder.clone()),
            Readable::Parts { parts, .. } => walk.reads.readable.extend(parts),
            Readable::Withheld => walk.reads.withheld.push(folder.clone()),
        }
    }
    let reads = &mut walk.reads;
    for paths in [&mut reads.readable, &mut reads.withheld] {
        paths.sort_unstable();
        paths.dedup();
    }
    reads.split_dirs.sort_unstable();
    reads.split_dirs.dedup_by(|later, kept| {
        let same = later.path == kept.path;
        if same {
            kept.holds_withheld_dir |= later.holds_withheld_dir;
        }
        same
    });
    walk.reads
}

enum Readable {
    /// Nothing under the directory is withheld.
    Whole,
    /// The directory's readable entries; it holds something withheld.
    Parts {
        parts: Vec<PathBuf>,
        holds_withheld_dir: bool,
    },
    /// The directory couldn't be checked.
    Withheld,
}

struct Walk {
    allowed: HashSet<PathBuf>,
    /// The nested projects every folder withholds.
    excluded: HashSet<PathBuf>,
    /// The spec's folders.
    folders: HashSet<PathBuf>,
    /// Each folder's ancestor below which its names are checked, where that
    /// isn't the folder itself.
    names_checked_below: HashMap<PathBuf, PathBuf>,
    /// The entries each folder's walk may visit.
    folder_budget: usize,
    /// The entries left to visit in the folder being walked.
    budget: usize,
    /// Whether the depth or the budget cut the folder being walked short.
    cut: bool,
    /// The spec's folders the walk went into inside the one it walked.
    entered: Vec<PathBuf>,
    reads: WorkspaceReads,
}

/// How far the walk's records went when a directory's walk began.
struct Marks {
    split_dirs: usize,
    withheld: usize,
    entered: usize,
}

impl Walk {
    fn marks(&self) -> Marks {
        Marks {
            split_dirs: self.reads.split_dirs.len(),
            withheld: self.reads.withheld.len(),
            entered: self.entered.len(),
        }
    }

    /// Withholds a directory whose walk got as far as `marks`: what its
    /// walk recorded inside it is withheld with it.
    fn withhold_since(&mut self, marks: Marks) -> Readable {
        self.reads.split_dirs.truncate(marks.split_dirs);
        self.reads.withheld.truncate(marks.withheld);
        self.entered.truncate(marks.entered);
        Readable::Withheld
    }

    /// What of `folder`, one of the spec's folders, may be read, walked as
    /// a folder of its own wherever the walk meets it: with its own budget
    /// and depth, its own top, and a warning when they cut it short. The
    /// walk of a folder it is inside goes on with what that folder had left.
    fn readable_in_folder(&mut self, folder: &Path) -> Readable {
        let outer_budget = std::mem::replace(&mut self.budget, self.folder_budget);
        let outer_cut = std::mem::replace(&mut self.cut, false);
        // A name is matched with the folder's own path below where its names
        // are checked: `.config` granted from its parent still withholds
        // `gcloud` inside it.
        let names_root = self
            .names_checked_below
            .get(folder)
            .cloned()
            .unwrap_or_else(|| folder.to_path_buf());
        let readable = self.readable_under(&names_root, folder, 0, true);
        if self.cut {
            tracing::warn!(
                "workspace folder {} is too large or too deep to check in full; \
                 lifecycle scripts can't read the part left unchecked",
                folder.display()
            );
        }
        self.budget = outer_budget;
        self.cut = outer_cut;
        readable
    }

    /// What of `dir`, inside the folder `root`, may be read. `at_top` says
    /// `dir` is `root`.
    fn readable_under(&mut self, root: &Path, dir: &Path, depth: usize, at_top: bool) -> Readable {
        if depth > MAX_DEPTH || self.budget == 0 {
            self.cut = true;
            return Readable::Withheld;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Readable::Withheld;
        };
        let marks = self.marks();
        let mut parts = Vec::new();
        let mut withheld = false;
        let mut withheld_dir = false;
        for entry in entries {
            // An entry the walk can't name, or one it has no budget left to
            // visit, withholds the whole directory: nothing tells what it
            // is.
            let Ok(entry) = entry else {
                return self.withhold_since(marks);
            };
            if self.budget == 0 {
                self.cut = true;
                return self.withhold_since(marks);
            }
            self.budget -= 1;
            let path = entry.path();
            let name = entry.file_name();
            let folded_name = folded(&name);
            // A nested project the script doesn't read, or git's data, is
            // kept from a listing too. LPM's state and build caches are
            // withheld without hiding their names: they aren't walked, and a
            // listing grant reaches every directory below it, so hiding what
            // is inside them, a checkout's `.git` in a tool's cache among it,
            // would take listing from the folder above, which nearly every
            // installed member holds them in. Their contents stay unreadable.
            if self.excluded.contains(&path)
                || !name_is_portable(&name)
                || folded_name.eq_ignore_ascii_case(GIT_NAME.as_bytes())
            {
                withheld = true;
                withheld_dir |= !entry.file_type().is_ok_and(|kind| kind.is_file());
                self.reads.withheld.push(path);
                continue;
            }
            if is_withheld_name(&folded_name, at_top) {
                withheld = true;
                self.reads.withheld.push(path);
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                withheld = true;
                withheld_dir = true;
                self.reads.withheld.push(path);
                continue;
            };
            // A link's target is granted, or not, on its own; inside a
            // directory granted entry by entry it isn't granted at all.
            // Only a name surrogate is a link: any other reparse point is
            // the entry itself.
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                if is_secret_dir(relative_to(&path, root)) {
                    withheld = true;
                    withheld_dir = true;
                    self.reads.withheld.push(path);
                    continue;
                }
                // Installed packages, and links to the store and to other
                // workspace folders, which are granted on their own.
                // When `node_modules/.lpm` exists (project-local or shared
                // workspace virtual store), withhold recursive access to
                // `node_modules/` so sibling packages inside `.lpm/<other-key>/`
                // are never exposed through workspace_read_dirs.
                if name == "node_modules" {
                    if path.join(".lpm").symlink_metadata().is_ok() {
                        withheld = true;
                        withheld_dir = true;
                        self.reads.withheld.push(path.clone());
                        let bin_dir = path.join(".bin");
                        if bin_dir
                            .symlink_metadata()
                            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
                        {
                            parts.push(bin_dir);
                        }
                    } else {
                        parts.push(path);
                    }
                    continue;
                }
                // A folder of the spec's met here is walked as its own walk
                // would, which then needn't run.
                let readable = if self.folders.contains(&path) {
                    self.entered.push(path.clone());
                    self.readable_in_folder(&path)
                } else {
                    self.readable_under(root, &path, depth + 1, false)
                };
                match readable {
                    Readable::Whole => parts.push(path),
                    Readable::Parts {
                        parts: inner,
                        holds_withheld_dir,
                    } => {
                        withheld = true;
                        withheld_dir |= holds_withheld_dir;
                        parts.extend(inner);
                    }
                    Readable::Withheld => {
                        withheld = true;
                        withheld_dir = true;
                        self.reads.withheld.push(path);
                    }
                }
            } else if metadata.is_file() {
                if is_secret_file(&folded_name, relative_to(&path, root))
                    && !self.allowed.contains(&path)
                {
                    withheld = true;
                    self.reads.withheld.push(path);
                } else {
                    parts.push(path);
                }
            } else {
                withheld = true;
                self.reads.withheld.push(path);
            }
        }
        if withheld {
            self.reads.split_dirs.push(SplitDir {
                path: dir.to_path_buf(),
                holds_withheld_dir: withheld_dir,
            });
            Readable::Parts {
                parts,
                holds_withheld_dir: withheld_dir,
            }
        } else {
            Readable::Whole
        }
    }
}

fn relative_to<'a>(path: &'a Path, root: &Path) -> &'a Path {
    path.strip_prefix(root).unwrap_or(path)
}

/// Whether `name` can be passed on to every backend as it is: the Windows
/// helper reads its paths back as lines of text, so there a name must be
/// valid Unicode without a control character.
fn name_is_portable(name: &OsStr) -> bool {
    !cfg!(windows)
        || name
            .to_str()
            .is_some_and(|name| !name.chars().any(char::is_control))
}

/// Whether a folder withholds an entry named `folded_name` whatever it is:
/// `at_top` says the entry is in the folder's own directory.
fn is_withheld_name(folded_name: &[u8], at_top: bool) -> bool {
    is_any(folded_name, STATE_NAMES)
        || is_any(folded_name, BUILD_CACHE_NAMES)
        || (at_top && is_any(folded_name, TOP_LEVEL_BUILD_CACHE_NAMES))
}

fn is_secret_file(folded_name: &[u8], relative: &Path) -> bool {
    SECRET_LITERAL_PATHS.iter().any(|secret| {
        if secret.contains('/') {
            ends_with_components(relative, secret)
        } else {
            folded_name.eq_ignore_ascii_case(secret.as_bytes())
        }
    }) || SECRET_FILE_EXTENSIONS.iter().any(|extension| {
        let extension = extension.as_bytes();
        folded_name.len() >= extension.len()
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
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            source_read_dirs: Vec::new(),
            workspace_read_dirs: folders,
            unix_socket_connect_allow: Vec::new(),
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
            names_checked_below: PathBuf::from("/"),
        }
    }

    fn folder_checked_below(dir: &Path, names_checked_below: &Path) -> WorkspaceReadDir {
        WorkspaceReadDir {
            names_checked_below: names_checked_below.to_path_buf(),
            ..folder(dir)
        }
    }

    /// A fresh folder, canonical, as the walk reports paths.
    fn temp_folder() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        (temp, root)
    }

    fn walk(folders: Vec<WorkspaceReadDir>) -> WorkspaceReads {
        workspace_reads(&spec_reading(folders, Vec::new()))
    }

    /// A walk of one folder with `budget` entries, as the walk of a
    /// spec's folders starts each.
    fn walk_with_budget(budget: usize) -> Walk {
        Walk {
            allowed: HashSet::new(),
            excluded: HashSet::new(),
            folders: HashSet::new(),
            names_checked_below: HashMap::new(),
            folder_budget: budget,
            budget,
            cut: false,
            entered: Vec::new(),
            reads: WorkspaceReads::default(),
        }
    }

    fn split_dir<'a>(reads: &'a WorkspaceReads, path: &Path) -> Option<&'a SplitDir> {
        reads.split_dirs.iter().find(|split| split.path == path)
    }

    fn readable(reads: &WorkspaceReads, path: &Path) -> bool {
        reads
            .readable
            .iter()
            .any(|granted| path.starts_with(granted))
    }

    #[test]
    fn a_folder_that_is_or_lies_in_a_withheld_directory_is_not_granted_at_all() {
        let (_temp, root) = temp_folder();
        for file in [
            ".aws/credentials",
            "work/secrets/tool/token.js",
            "repo/.git/hooks/run.js",
            "home/.config/gcloud/credentials.db",
            "plain/index.js",
        ] {
            write(&root, file);
        }

        let reads = walk(
            [
                ".aws",
                "work/secrets/tool",
                "repo/.git/hooks",
                "home/.config/gcloud",
                "plain",
            ]
            .into_iter()
            .map(|dir| folder(&root.join(dir)))
            .collect(),
        );

        assert_eq!(reads.readable, vec![root.join("plain")]);
        for withheld in [
            ".aws",
            "work/secrets/tool",
            "repo/.git/hooks",
            "home/.config/gcloud",
        ] {
            assert!(
                !readable(&reads, &root.join(withheld).join("x")),
                "{withheld} is withheld whole: {reads:?}"
            );
        }
    }

    #[test]
    fn a_folder_granted_from_its_parent_withholds_secrets_named_from_there() {
        let (_temp, root) = temp_folder();
        for file in ["ws/.config/gcloud/creds.json", "ws/.config/other.txt"] {
            write(&root, file);
        }

        let reads = walk(vec![folder_checked_below(
            &root.join("ws/.config"),
            &root.join("ws"),
        )]);

        assert!(
            !readable(&reads, &root.join("ws/.config/gcloud/creds.json")),
            "{reads:?}"
        );
        assert!(
            readable(&reads, &root.join("ws/.config/other.txt")),
            "{reads:?}"
        );
    }

    #[test]
    fn names_above_where_a_folders_path_is_checked_do_not_withhold_it() {
        let (_temp, root) = temp_folder();
        for file in [
            "secrets/ws/packages/lib/index.js",
            "ws/packages/secrets/index.js",
            "ws/secrets/tool/index.js",
        ] {
            write(&root, file);
        }

        let reads = walk(vec![
            folder_checked_below(
                &root.join("secrets/ws/packages/lib"),
                &root.join("secrets/ws"),
            ),
            folder_checked_below(
                &root.join("ws/packages/secrets"),
                &root.join("ws/packages/secrets"),
            ),
            folder_checked_below(&root.join("ws/secrets/tool"), &root.join("ws")),
        ]);

        assert!(
            readable(&reads, &root.join("secrets/ws/packages/lib/index.js")),
            "{reads:?}"
        );
        assert!(
            readable(&reads, &root.join("ws/packages/secrets/index.js")),
            "{reads:?}"
        );
        assert!(
            !readable(&reads, &root.join("ws/secrets/tool/index.js")),
            "{reads:?}"
        );
    }

    #[test]
    fn a_folder_without_withheld_files_is_read_whole() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        write(&root, "src/lib.js");

        let reads = walk(vec![folder(&root)]);

        assert_eq!(reads.readable, vec![root]);
        assert!(reads.withheld.is_empty() && reads.split_dirs.is_empty());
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
            ".pem",
            "sub/.key",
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
            ".pem",
            "sub/.key",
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
        assert!(split_dir(&reads, &root).is_some_and(|split| split.holds_withheld_dir));
        assert!(
            split_dir(&reads, &root.join("config")).is_some_and(|split| !split.holds_withheld_dir),
            "config holds a withheld file only: {reads:?}"
        );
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
            names_checked_below: root.clone(),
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

        let reads = workspace_reads(&spec_reading(vec![folder(&root)], vec![root.join(".env")]));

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
    fn a_secret_created_after_an_earlier_walk_of_the_same_folder_is_withheld() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        let spec = spec_reading(vec![folder(&root)], Vec::new());
        assert!(workspace_reads(&spec).withheld.is_empty());

        write(&root, ".env");

        assert!(
            workspace_reads(&spec).withheld.contains(&root.join(".env")),
            "a later launch walks the folder again"
        );
    }

    #[test]
    fn source_directories_named_like_build_caches_below_the_top_stay_readable() {
        let (_temp, root) = temp_folder();
        for file in [
            "index.js",
            "lib/target/node.js",
            "src/coverage/report.js",
            "src/.cache/entry.js",
            "dist/.yarn/plugin.js",
            "target/debug/huge.bin",
            "coverage/lcov.info",
            "src/.next/server.js",
            "packages/web/.turbo/log",
        ] {
            write(&root, file);
        }

        let reads = walk(vec![folder(&root)]);

        for kept in [
            "lib/target/node.js",
            "src/coverage/report.js",
            "src/.cache/entry.js",
            "dist/.yarn/plugin.js",
        ] {
            assert!(readable(&reads, &root.join(kept)), "{kept}: {reads:?}");
        }
        for withheld in [
            "target/debug/huge.bin",
            "coverage/lcov.info",
            "src/.next/server.js",
            "packages/web/.turbo/log",
        ] {
            assert!(
                !readable(&reads, &root.join(withheld)),
                "{withheld}: {reads:?}"
            );
        }
    }

    #[test]
    fn a_git_file_of_a_linked_worktree_is_withheld() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        fs::write(root.join(".git"), "gitdir: /elsewhere/.git/worktrees/ws\n").unwrap();
        write(&root, "vendor/lib/.Git");

        let reads = walk(vec![folder(&root)]);

        assert!(!readable(&reads, &root.join(".git")), "{reads:?}");
        assert!(
            !readable(&reads, &root.join("vendor/lib/.Git")),
            "{reads:?}"
        );
        assert!(readable(&reads, &root.join("index.js")), "{reads:?}");
    }

    #[test]
    fn a_directory_cut_short_by_the_budget_leaves_nothing_of_its_finished_children() {
        let (_temp, root) = temp_folder();
        // Three directories of one entry each: whatever order they are
        // listed in, two finish and the third is the visit the budget lacks.
        for directory in ["a", "b", "c"] {
            write(&root, &format!("{directory}/.env"));
        }
        let mut walk = walk_with_budget(4);

        let result = walk.readable_under(&root, &root, 0, true);

        assert!(matches!(result, Readable::Withheld));
        assert!(
            walk.reads.split_dirs.is_empty() && walk.reads.withheld.is_empty(),
            "{:?}",
            walk.reads
        );
    }

    #[test]
    fn a_tree_past_the_entry_budget_is_withheld_rather_than_refusing_the_run() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        let mut walk = walk_with_budget(0);

        assert!(matches!(
            walk.readable_under(&root, &root, 0, true),
            Readable::Withheld
        ));
        assert!(walk.cut, "a cut folder is named in a warning");
    }

    #[test]
    fn each_folder_has_a_budget_of_its_own() {
        let (_temp, root) = temp_folder();
        for index in 0..6 {
            write(&root, &format!("large/{index}.js"));
        }
        write(&root, "small/index.js");
        let spec = spec_reading(
            vec![folder(&root.join("large")), folder(&root.join("small"))],
            Vec::new(),
        );

        let reads = walk_workspace_folders(&spec, 4);

        assert!(reads.withheld.contains(&root.join("large")), "{reads:?}");
        assert_eq!(reads.readable, vec![root.join("small")], "{reads:?}");
    }

    /// The budget and depth of a folder granted inside another are its
    /// own: the outer folder's entries don't use them up, and the inner
    /// folder's don't use up the outer one's.
    #[test]
    fn a_nested_folder_has_a_budget_of_its_own_separate_from_its_outer_folder() {
        let (_temp, root) = temp_folder();
        write(&root, "x.js");
        // The inner folder holds one directory, so whatever order its
        // entries come in, the walk of the outer one would cut it last.
        for index in 0..5 {
            write(&root, &format!("g/deep/{index}.js"));
        }
        let inner = root.join("g");
        let spec = spec_reading(vec![folder(&root), folder(&inner)], Vec::new());

        let reads = walk_workspace_folders(&spec, 6);

        for index in 0..5 {
            let file = inner.join(format!("deep/{index}.js"));
            assert!(readable(&reads, &file), "{}: {reads:?}", file.display());
        }
        assert!(readable(&reads, &root.join("x.js")), "{reads:?}");
    }

    #[test]
    fn a_folder_inside_another_is_walked_once_by_its_own_rules() {
        let (_temp, root) = temp_folder();
        for file in [
            "index.js",
            "lib/target/out.js",
            "packages/helper/index.js",
            "packages/helper/target/out.js",
            "packages/helper/lib/target/node.js",
        ] {
            write(&root, file);
        }
        let helper = root.join("packages/helper");

        let reads = walk(vec![folder(&root), folder(&helper)]);

        assert!(
            readable(&reads, &root.join("lib/target/out.js")),
            "{reads:?}"
        );
        assert!(
            readable(&reads, &helper.join("lib/target/node.js")),
            "{reads:?}"
        );
        assert!(
            !readable(&reads, &helper.join("target/out.js")),
            "{reads:?}"
        );
        assert_eq!(
            reads.withheld,
            vec![helper.join("target")],
            "the inner folder's walk isn't repeated: {reads:?}"
        );
    }

    #[test]
    fn a_folder_inside_a_withheld_project_is_walked_on_its_own() {
        let (_temp, root) = temp_folder();
        write(&root, "index.js");
        write(&root, "packages/helper/src/index.ts");
        write(&root, "packages/helper/dist/index.js");
        let helper = root.join("packages/helper");

        let reads = walk(vec![
            WorkspaceReadDir {
                dir: root.clone(),
                names_checked_below: root,
                excluded: vec![helper.clone()],
            },
            folder(&helper.join("dist")),
        ]);

        assert!(readable(&reads, &helper.join("dist/index.js")), "{reads:?}");
        assert!(!readable(&reads, &helper.join("src/index.ts")), "{reads:?}");
    }

    #[test]
    fn a_split_directory_says_whether_it_holds_a_withheld_directory_at_any_depth() {
        let (_temp, root) = temp_folder();
        for file in [
            "src/lib.js",
            "src/deep/inner/.aws/credentials",
            "src/deep/inner/keep.js",
            "docs/.env",
            "docs/guide.md",
        ] {
            write(&root, file);
        }

        let reads = walk(vec![folder(&root)]);

        for holds in ["src", "src/deep", "src/deep/inner"] {
            assert!(
                split_dir(&reads, &root.join(holds)).is_some_and(|split| split.holds_withheld_dir),
                "{holds}: {reads:?}"
            );
        }
        assert!(
            split_dir(&reads, &root.join("docs")).is_some_and(|split| !split.holds_withheld_dir),
            "{reads:?}"
        );
    }

    #[test]
    fn a_suffix_matches_the_last_components_in_any_case() {
        for (relative, suffix, matches) in [
            ("tools/.config/gcloud", ".config/gcloud", true),
            ("tools/.Config/GCLOUD", ".config/gcloud", true),
            ("gcloud", ".config/gcloud", false),
            ("tools/.config/gcloud/inner", ".config/gcloud", false),
            ("deploy/.ssh", ".ssh", true),
            ("deploy/x.ssh", ".ssh", false),
            ("", ".ssh", false),
        ] {
            assert_eq!(
                ends_with_components(Path::new(relative), suffix),
                matches,
                "{relative} ends with {suffix}"
            );
        }
    }

    #[test]
    fn workspace_reads_withhold_node_modules_containing_project_local_virtual_store() {
        let (_temp, root) = temp_folder();
        write(&root, "src/index.js");
        write(&root, "node_modules/.bin/tool");
        write(
            &root,
            "node_modules/.lpm/sibling@1.0.0+bbbbbbbbbbbbbbbb/node_modules/sibling/secret.js",
        );

        let reads = walk(vec![folder(&root)]);

        assert!(readable(&reads, &root.join("src/index.js")), "{reads:?}");
        assert!(
            readable(&reads, &root.join("node_modules/.bin/tool")),
            "{reads:?}"
        );
        assert!(
            !readable(
                &reads,
                &root.join(
                    "node_modules/.lpm/sibling@1.0.0+bbbbbbbbbbbbbbbb/node_modules/sibling/secret.js"
                )
            ),
            "workspace_reads must never expose sibling packages under node_modules/.lpm: {reads:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_name_with_a_control_character_is_withheld_on_windows() {
        assert!(!name_is_portable(OsStr::new("bad\nC:\\Users")));
        assert!(!name_is_portable(OsStr::new("cr\rname")));
        assert!(name_is_portable(OsStr::new("index.js")));
    }
}
