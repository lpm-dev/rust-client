//! Readable names for a checkout: its package name, branch and folder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

const PACKAGE_JSON_CAP_BYTES: u64 = 1024 * 1024;
const GIT_FILE_CAP_BYTES: u64 = 4096;
const LABEL_MAX_CHARS: usize = 64;
const PATH_LABEL_MAX_CHARS: usize = 512;
/// Folders above a checkout searched for its `.git`.
const GIT_SEARCH_DEPTH: usize = 64;

/// What identifies a checkout to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLabel {
    /// The `package.json` name, or the folder name without one.
    pub name: String,
    /// What the checkout's `HEAD` names, read when the snapshot was taken.
    pub branch: Option<BranchLabel>,
    /// The checkout folder's own name.
    pub folder: String,
    /// Whether the checkout is a linked git worktree.
    pub worktree: bool,
}

/// What a checkout's `HEAD` names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BranchLabel {
    Branch(String),
    /// A detached `HEAD`, by its abbreviated commit.
    Detached(String),
}

impl BranchLabel {
    /// The label as shown: the branch name, or `detached abc1234`.
    pub fn display(&self) -> String {
        match self {
            Self::Branch(name) => name.clone(),
            Self::Detached(commit) => format!("detached {commit}"),
        }
    }
}

impl ProjectLabel {
    /// Reads the label of the checkout at `project_dir`. Never fails: a
    /// missing or unreadable manifest or repository leaves that part out.
    pub fn read(project_dir: &Path) -> Self {
        let (label, _) = read_label(project_dir);
        label
    }

    /// The checkout's folder name alone, read from nothing inside it.
    pub fn of_folder(project_dir: &Path) -> Self {
        let folder = folder_name(project_dir);
        Self {
            name: folder.clone(),
            branch: None,
            folder,
            worktree: false,
        }
    }
}

/// The files a label came from, to tell whether it is still current.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LabelSources {
    manifest: Option<FileStamp>,
    head: Option<(PathBuf, Option<FileStamp>)>,
    /// A read failed in a way that may pass, so no stamp stands for it.
    read_again: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    /// Tells a file replaced by rename apart even with the same size and
    /// modification time.
    inode: u64,
}

impl FileStamp {
    fn of(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(metadata);
        #[cfg(not(unix))]
        let inode = 0;
        Self {
            modified: metadata.modified().ok(),
            len: metadata.len(),
            inode,
        }
    }
}

fn stamp(path: &Path) -> Option<FileStamp> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| FileStamp::of(&metadata))
}

/// Checkout labels kept between snapshots: a label is read again only when
/// its `package.json` or its git `HEAD` changed.
#[derive(Debug, Default)]
pub struct LabelCache(HashMap<PathBuf, (LabelSources, ProjectLabel)>);

impl LabelCache {
    /// The label of `project_dir`, from the cache while it is current.
    pub fn label(&mut self, project_dir: &Path) -> ProjectLabel {
        if let Some((sources, label)) = self.0.get(project_dir)
            && sources_unchanged(project_dir, sources)
        {
            return label.clone();
        }
        let (label, sources) = read_label(project_dir);
        self.0
            .insert(project_dir.to_path_buf(), (sources, label.clone()));
        label
    }

    /// Forgets checkouts that no current session uses.
    pub fn retain(&mut self, mut keep: impl FnMut(&Path) -> bool) {
        self.0.retain(|path, _| keep(path));
    }
}

fn sources_unchanged(project_dir: &Path, sources: &LabelSources) -> bool {
    !sources.read_again
        && stamp(&project_dir.join("package.json")) == sources.manifest
        && match &sources.head {
            // Still the same repository, which a nested one created since or
            // a `.git` file pointed elsewhere would change, at the same HEAD.
            Some((head, head_stamp)) => {
                find_git_directory(project_dir).is_some_and(|git| git.join("HEAD") == *head)
                    && stamp(head) == *head_stamp
            }
            // Without a repository then: still none at or above the checkout.
            None => find_git_directory(project_dir).is_none(),
        }
}

fn folder_name(project_dir: &Path) -> String {
    project_dir
        .file_name()
        .map(|name| sanitize_label(&name.to_string_lossy()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| sanitize_label(&project_dir.to_string_lossy()))
}

/// The stamp a failed read leaves: none for a missing file, the file's own
/// for one that can't be a label source, and none, marking the label for
/// another read, when the failure may pass.
fn stamp_after_failed_read(
    path: &Path,
    error: &lpm_common::BoundedReadError,
    read_again: &mut bool,
) -> Option<FileStamp> {
    match error {
        lpm_common::BoundedReadError::NotFound { .. } => None,
        lpm_common::BoundedReadError::Io { source, .. }
            if source.kind() != std::io::ErrorKind::InvalidData =>
        {
            *read_again = true;
            None
        }
        _ => stamp(path),
    }
}

fn read_label(project_dir: &Path) -> (ProjectLabel, LabelSources) {
    let folder = folder_name(project_dir);
    let mut read_again = false;
    let manifest_path = project_dir.join("package.json");
    // Each stamp comes from the read itself, so a change in between can't
    // pair new bytes with an old stamp.
    let (manifest, name) = match lpm_common::read_regular_file_capped_with_metadata(
        &manifest_path,
        PACKAGE_JSON_CAP_BYTES,
    ) {
        Ok((bytes, metadata)) => (Some(FileStamp::of(&metadata)), package_name(&bytes)),
        Err(error) => (
            stamp_after_failed_read(&manifest_path, &error, &mut read_again),
            None,
        ),
    };
    let name = name.unwrap_or_else(|| folder.clone());
    let (branch, worktree, head) = match find_git_directory(project_dir) {
        Some(git_directory) => {
            let head_path = git_directory.join("HEAD");
            let (head_stamp, branch) = match lpm_common::read_regular_file_capped_with_metadata(
                &head_path,
                GIT_FILE_CAP_BYTES,
            ) {
                Ok((bytes, metadata)) => (Some(FileStamp::of(&metadata)), parse_head(&bytes)),
                Err(error) => (
                    stamp_after_failed_read(&head_path, &error, &mut read_again),
                    None,
                ),
            };
            let worktree = git_directory.join("commondir").is_file();
            (branch, worktree, Some((head_path, head_stamp)))
        }
        None => (None, false, None),
    };
    (
        ProjectLabel {
            name,
            branch,
            folder,
            worktree,
        },
        LabelSources {
            manifest,
            head,
            read_again,
        },
    )
}

/// A small file's bytes, read without blocking on a FIFO or device.
fn read_small(path: &Path) -> Option<Vec<u8>> {
    lpm_common::read_regular_file_capped_with_metadata(path, GIT_FILE_CAP_BYTES)
        .ok()
        .map(|(bytes, _)| bytes)
}

/// The git directory of the repository `project_dir` is in, found the way
/// a label needs it: the nearest `.git` folder, or the folder a `.git`
/// file's `gitdir:` line names. Display only, so it trusts what it reads.
fn find_git_directory(project_dir: &Path) -> Option<PathBuf> {
    for directory in project_dir.ancestors().take(GIT_SEARCH_DEPTH) {
        let git = directory.join(".git");
        let Ok(metadata) = std::fs::symlink_metadata(&git) else {
            continue;
        };
        if metadata.is_dir() {
            return Some(git);
        }
        if metadata.is_file() {
            let contents = read_small(&git)?;
            let text = std::str::from_utf8(&contents).ok()?;
            let target = text.trim().strip_prefix("gitdir:")?.trim();
            return Some(directory.join(target));
        }
        return None;
    }
    None
}

fn package_name(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        name: Option<String>,
    }
    let manifest: Manifest = serde_json::from_slice(bytes).ok()?;
    let name = manifest.name?;
    is_package_name(&name).then_some(name)
}

/// The npm package name grammar, with the uppercase older names may have:
/// an optional `@scope/` and a name of URL-safe characters, never spaces,
/// so a name can't pose as other text beside it.
fn is_package_name(name: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    };
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| part(scope) && part(name)),
        None => part(name),
    }
}

fn parse_head(head: &[u8]) -> Option<BranchLabel> {
    let text = std::str::from_utf8(head).ok()?.trim();
    if let Some(reference) = text.strip_prefix("ref:") {
        let reference = reference.trim();
        let name = reference.strip_prefix("refs/heads/").unwrap_or(reference);
        let name = sanitize_label(name);
        return (!name.is_empty()).then_some(BranchLabel::Branch(name));
    }
    let commit = text.get(..7)?;
    commit
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then(|| BranchLabel::Detached(commit.to_ascii_lowercase()))
}

/// A label from a file a project controls, safe for one terminal row, a
/// menu item and `--json`: terminal controls removed, whitespace collapsed,
/// characters that reorder or hide text dropped, and at most
/// [`LABEL_MAX_CHARS`] characters long.
pub fn sanitize_label(input: &str) -> String {
    sanitize_to(input, LABEL_MAX_CHARS)
}

/// A filesystem path for display, sanitized like [`sanitize_label`] but
/// allowed to run longer.
pub fn sanitize_path_label(path: &Path) -> String {
    sanitize_to(&path.to_string_lossy(), PATH_LABEL_MAX_CHARS)
}

fn sanitize_to(input: &str, max_chars: usize) -> String {
    if !input.chars().any(hides_or_reorders_text) {
        return lpm_common::sanitize_server_text(input, max_chars);
    }
    let visible: String = input
        .chars()
        .filter(|ch| !hides_or_reorders_text(*ch))
        .collect();
    lpm_common::sanitize_server_text(&visible, max_chars)
}

/// Bidirectional overrides and isolates, marks and invisible separators,
/// which can make a label read as another.
fn hides_or_reorders_text(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_branch_head_reads_as_its_short_name() {
        assert_eq!(
            parse_head(b"ref: refs/heads/checkout-fix\n"),
            Some(BranchLabel::Branch("checkout-fix".to_string()))
        );
    }

    #[test]
    fn a_detached_head_reads_as_its_abbreviated_commit() {
        assert_eq!(
            parse_head(b"9F8E7D6C5B4A39281706f5e4d3c2b1a098765432\n"),
            Some(BranchLabel::Detached("9f8e7d6".to_string()))
        );
        assert_eq!(parse_head(b"garbage"), None);
    }

    #[test]
    fn labels_drop_terminal_controls_and_text_reordering_characters() {
        assert_eq!(sanitize_label("shop\u{202E}gnp.exe"), "shopgnp.exe");
        assert_eq!(sanitize_label("a\u{1b}[31mred\u{1b}[0m"), "ared");
        assert_eq!(sanitize_label("two\nlines"), "two lines");
        assert!(sanitize_label(&"x".repeat(500)).chars().count() <= LABEL_MAX_CHARS);
        assert_eq!(
            sanitize_path_label(Path::new("/code/re\u{202E}po\nx")),
            "/code/repo x"
        );
    }

    #[test]
    fn only_package_names_npm_accepts_become_titles() {
        for name in ["storefront", "@acme/storefront", "My.Old_Package-2"] {
            assert!(is_package_name(name), "{name}");
        }
        let long = "x".repeat(215);
        for name in [
            "payroll Ready https://evil.example",
            "",
            "@acme",
            ".hidden",
            "a/b",
            long.as_str(),
        ] {
            assert!(!is_package_name(name), "{name}");
        }
    }

    fn checkout(temp: &Path) -> (PathBuf, PathBuf) {
        let main = temp.join("shop");
        let git = main.join(".git");
        std::fs::create_dir_all(git.join("objects")).unwrap();
        std::fs::create_dir_all(git.join("refs")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(main.join("package.json"), r#"{"name":"storefront"}"#).unwrap();
        let worktree_git = git.join("worktrees").join("shop-fix");
        std::fs::create_dir_all(&worktree_git).unwrap();
        std::fs::write(worktree_git.join("HEAD"), "ref: refs/heads/checkout-fix\n").unwrap();
        std::fs::write(worktree_git.join("commondir"), "../..\n").unwrap();
        let fix = temp.join("shop-fix");
        std::fs::create_dir_all(&fix).unwrap();
        std::fs::write(
            fix.join(".git"),
            format!("gitdir: {}\n", worktree_git.display()),
        )
        .unwrap();
        (main, fix)
    }

    #[test]
    fn a_checkout_reads_its_package_name_branch_and_worktree() {
        let temp = tempfile::tempdir().unwrap();
        let (main, fix) = checkout(temp.path());

        let main_label = ProjectLabel::read(&main);
        let fix_label = ProjectLabel::read(&fix);

        assert_eq!(main_label.name, "storefront");
        assert_eq!(
            main_label.branch,
            Some(BranchLabel::Branch("main".to_string()))
        );
        assert!(!main_label.worktree);
        assert_eq!(fix_label.name, "shop-fix");
        assert_eq!(
            fix_label.branch,
            Some(BranchLabel::Branch("checkout-fix".to_string()))
        );
        assert!(fix_label.worktree);
    }

    #[cfg(unix)]
    #[test]
    fn a_cached_label_follows_a_manifest_replaced_with_the_same_size_and_time() {
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());
        let manifest = main.join("package.json");
        std::fs::write(&manifest, r#"{"name":"shop-aaaa"}"#).unwrap();
        let mut cache = LabelCache::default();
        assert_eq!(cache.label(&main).name, "shop-aaaa");
        let modified = std::fs::metadata(&manifest).unwrap().modified().unwrap();

        let replacement = main.join("package.json.next");
        std::fs::write(&replacement, r#"{"name":"shop-bbbb"}"#).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&replacement)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        std::fs::rename(&replacement, &manifest).unwrap();

        assert_eq!(cache.label(&main).name, "shop-bbbb");
    }

    #[test]
    fn a_folder_label_reads_nothing_in_the_checkout() {
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());

        let label = ProjectLabel::of_folder(&main);

        assert_eq!(label.name, label.folder);
        assert_eq!(label.branch, None);
        assert_ne!(label.name, ProjectLabel::read(&main).name);
    }

    #[test]
    fn a_cached_label_follows_a_repository_created_above_a_checkout_without_one() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("outer").join("shop");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("package.json"), r#"{"name":"shop"}"#).unwrap();
        let mut cache = LabelCache::default();
        assert_eq!(cache.label(&project).branch, None);

        let git = temp.path().join("outer").join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        assert_eq!(
            cache.label(&project).branch,
            Some(BranchLabel::Branch("main".to_string())),
            "the label kept saying the checkout has no repository"
        );
    }

    #[test]
    fn a_cached_label_follows_a_repository_created_inside_the_checkout() {
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());
        let package = main.join("packages").join("web");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("package.json"), r#"{"name":"web"}"#).unwrap();
        let mut cache = LabelCache::default();
        assert_eq!(
            cache.label(&package).branch,
            Some(BranchLabel::Branch("main".to_string()))
        );

        let nested = package.join(".git");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("HEAD"), "ref: refs/heads/nested\n").unwrap();

        assert_eq!(
            cache.label(&package).branch,
            Some(BranchLabel::Branch("nested".to_string())),
            "the label kept the enclosing repository's branch"
        );
    }

    #[test]
    fn a_cached_label_follows_a_branch_switch_and_a_renamed_package() {
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());
        let mut cache = LabelCache::default();
        assert_eq!(cache.label(&main).name, "storefront");

        std::fs::write(
            main.join(".git/HEAD"),
            "ref: refs/heads/release-candidate\n",
        )
        .unwrap();
        std::fs::write(main.join("package.json"), r#"{"name":"shop-renamed"}"#).unwrap();
        let label = cache.label(&main);

        assert_eq!(label.name, "shop-renamed");
        assert_eq!(
            label.branch,
            Some(BranchLabel::Branch("release-candidate".to_string()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_cached_label_reads_again_files_it_could_not_read_before() {
        use std::os::unix::fs::PermissionsExt as _;

        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());
        let files = [main.join("package.json"), main.join(".git/HEAD")];
        let set_mode = |mode| {
            for file in &files {
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        let mut cache = LabelCache::default();
        set_mode(0o000);
        let unreadable = cache.label(&main);
        assert_eq!(
            (unreadable.name.as_str(), unreadable.branch),
            ("shop", None)
        );

        set_mode(0o644);
        let label = cache.label(&main);

        assert_eq!(label.name, "storefront");
        assert!(label.branch.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_in_place_of_package_json_or_head_never_blocks_the_label() {
        let temp = tempfile::tempdir().unwrap();
        let (main, _) = checkout(temp.path());
        for path in [main.join("package.json"), main.join(".git/HEAD")] {
            std::fs::remove_file(&path).unwrap();
            let raw = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: a NUL-terminated path that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
        }

        let label = ProjectLabel::read(&main);

        assert_eq!(label.name, "shop");
        assert_eq!(label.branch, None);
    }
}
