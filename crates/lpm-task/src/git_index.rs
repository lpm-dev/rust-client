//! The files a Git repository tracks, read from its index.
//!
//! An ignore rule doesn't apply to a file Git tracks already, which only the
//! index tells. Reading it here takes a fraction of what starting `git` does.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

const MAX_INDEX_BYTES: u64 = 512 * 1024 * 1024;
const FILE_TYPE: u32 = 0o170_000;
const REGULAR_FILE: u32 = 0o100_000;
const SYMLINK: u32 = 0o120_000;
const EXTENDED: u16 = 0x4000;

/// Paths relative to the repository's root, spelled with `/` and in byte
/// order.
pub(crate) struct TrackedFiles {
    paths: Vec<Vec<u8>>,
    /// The ones of `paths` that are links, whose targets Git may not have.
    links: Vec<Vec<u8>>,
    /// Whether every one of `paths` is tracked. The shared part of a split
    /// index also has files that were removed since.
    exact: bool,
}

impl TrackedFiles {
    /// The index of the repository at `root`, or `None` when it has none or
    /// keeps it in a form this doesn't read.
    pub(crate) fn of(root: &Path) -> Option<Arc<Self>> {
        type Cache = HashMap<PathBuf, (u64, Option<SystemTime>, Option<Arc<TrackedFiles>>)>;
        static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

        let git_directory = git_directory(root)?;
        let index = git_directory.join("index");
        let metadata = std::fs::metadata(&index).ok()?;
        let stamp = (metadata.len(), metadata.modified().ok());
        let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        let cache = cache.get_or_insert_with(HashMap::new);
        if let Some((len, modified, tracked)) = cache.get(&index)
            && (*len, *modified) == stamp
        {
            return tracked.clone();
        }
        let tracked = lpm_common::read_file_capped(&index, MAX_INDEX_BYTES)
            .ok()
            .and_then(|content| Self::read(&content, &git_directory))
            .map(Arc::new);
        cache.insert(index, (stamp.0, stamp.1, tracked.clone()));
        tracked
    }

    fn read(content: &[u8], git_directory: &Path) -> Option<Self> {
        let object_id_len = object_id_len(git_directory);
        let mut index = parse(content, object_id_len)?;
        let exact = index.shared_part.is_none();
        if let Some(id) = &index.shared_part {
            let shared = git_directory.join(format!("sharedindex.{}", hex::encode(id)));
            let content = lpm_common::read_file_capped(&shared, MAX_INDEX_BYTES).ok()?;
            let shared = parse(&content, object_id_len)?;
            index.paths.extend(shared.paths);
            index.links.extend(shared.links);
        }
        for paths in [&mut index.paths, &mut index.links] {
            paths.sort_unstable();
            paths.dedup();
        }
        Some(Self {
            paths: index.paths,
            links: index.links,
            exact,
        })
    }

    /// The tracked files at or below `path`.
    pub(crate) fn at_or_below<'a>(
        &'a self,
        path: &Path,
    ) -> impl Iterator<Item = PathBuf> + use<'a> {
        let path = spelled(path);
        let start = self.paths.partition_point(|tracked| tracked < &path);
        self.paths[start..]
            .iter()
            .take_while({
                let path = path.clone();
                move |tracked| tracked.starts_with(&path)
            })
            .filter(move |tracked| matches!(tracked.get(path.len()), None | Some(b'/')))
            .filter_map(|tracked| native(tracked))
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
        self.paths.binary_search(&spelled(path)).is_ok()
    }

    /// Whether everyone with the repository has what is read at `path`: it is
    /// tracked, and not as a link to somewhere else.
    pub(crate) fn has_contents_of(&self, path: &Path) -> bool {
        self.exact && self.contains(path) && self.links.binary_search(&spelled(path)).is_err()
    }
}

fn spelled(path: &Path) -> Vec<u8> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if cfg!(windows) {
        bytes
            .iter()
            .map(|byte| if *byte == b'\\' { b'/' } else { *byte })
            .collect()
    } else {
        bytes.to_vec()
    }
}

#[cfg(unix)]
#[expect(clippy::unnecessary_wraps, reason = "Windows paths must be UTF-8")]
fn native(path: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

#[cfg(not(unix))]
fn native(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path)
        .ok()
        .map(|path| path.split('/').collect())
}

/// `.git` itself, or the folder it names in a linked worktree or submodule.
fn git_directory(root: &Path) -> Option<PathBuf> {
    let git = root.join(".git");
    if git.is_dir() {
        return Some(git);
    }
    let content = lpm_common::read_text_file_capped(&git, 64 * 1024).ok()?;
    let named = content.strip_prefix("gitdir:")?.trim();
    Some(root.join(named))
}

/// Where Git keeps what the linked worktrees of a repository share.
fn common_directory(git_directory: &Path) -> PathBuf {
    lpm_common::read_text_file_capped(&git_directory.join("commondir"), 64 * 1024).map_or_else(
        |_| git_directory.to_path_buf(),
        |common| git_directory.join(common.trim()),
    )
}

/// The ignore rules of the repository at `root` that aren't part of it.
pub(crate) fn exclude_file(root: &Path) -> Option<PathBuf> {
    git_directory(root).map(|directory| common_directory(&directory).join("info/exclude"))
}

fn object_id_len(git_directory: &Path) -> usize {
    let config = common_directory(git_directory).join("config");
    let sha256 = lpm_common::read_text_file_capped(&config, 1024 * 1024).is_ok_and(|config| {
        config.lines().any(|line| {
            line.split_once('=').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("objectformat")
                    && value.trim().eq_ignore_ascii_case("sha256")
            })
        })
    });
    if sha256 { 32 } else { 20 }
}

#[derive(Default)]
struct Index {
    paths: Vec<Vec<u8>>,
    links: Vec<Vec<u8>>,
    /// The id of the index this one holds only the changes since.
    shared_part: Option<Vec<u8>>,
}

/// The regular files and links in an index of version 2, 3 or 4.
fn parse(content: &[u8], object_id_len: usize) -> Option<Index> {
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(
            content.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    let version = u32_at(4)?;
    if content.get(..4)? != b"DIRC" || !(2..=4).contains(&version) {
        return None;
    }
    let count = u32_at(8)? as usize;
    let mut index = Index {
        paths: Vec::with_capacity(count.min(content.len() / 62)),
        ..Index::default()
    };
    let mut previous: Vec<u8> = Vec::new();
    let mut at = 12;
    for _ in 0..count {
        let start = at;
        let mode = u32_at(start + 24)?;
        let flags_at = start + 40 + object_id_len;
        let flags = u16::from_be_bytes(content.get(flags_at..flags_at + 2)?.try_into().ok()?);
        let mut name_at = flags_at + 2;
        if flags & EXTENDED != 0 {
            name_at += 2;
        }
        if version == 4 {
            let (stripped, next) = offset_varint(content, name_at)?;
            previous.truncate(previous.len().checked_sub(stripped)?);
            name_at = next;
        } else {
            previous.clear();
        }
        let rest = content.get(name_at..)?;
        let len = rest.iter().position(|byte| *byte == 0)?;
        previous.extend_from_slice(&rest[..len]);
        at = if version == 4 {
            name_at + len + 1
        } else {
            // Entries end with one to eight NULs, up to a multiple of eight.
            start + (name_at + len - start + 8) / 8 * 8
        };
        // An entry that replaces one of the shared part has no path.
        if matches!(mode & FILE_TYPE, REGULAR_FILE | SYMLINK) && !previous.is_empty() {
            index.paths.push(previous.clone());
            if mode & FILE_TYPE == SYMLINK {
                index.links.push(previous.clone());
            }
        }
    }
    let mut extension = at;
    while extension + 8 + object_id_len <= content.len() {
        if content.get(extension..extension + 4)? == b"link" {
            let id = content.get(extension + 8..extension + 8 + object_id_len)?;
            index.shared_part = id.iter().any(|byte| *byte != 0).then(|| id.to_vec());
        }
        extension += 8 + u32_at(extension + 4)? as usize;
    }
    Some(index)
}

fn offset_varint(content: &[u8], mut at: usize) -> Option<(usize, usize)> {
    let mut byte = *content.get(at)?;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        at += 1;
        byte = *content.get(at)?;
        value = value
            .checked_add(1)?
            .checked_mul(128)?
            .checked_add(usize::from(byte & 0x7f))?;
    }
    Some((value, at + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .current_dir(root)
            .args(["-c", "core.autocrlf=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    }

    fn write(root: &Path, relative: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, relative).unwrap();
    }

    const TRACKED: &[&str] = &[
        "a",
        "app-data/x",
        "app/deeply/nested/folder/with/a/long/name/file.ts",
        "app/index.ts",
        "app/index.tsx",
        "é.txt",
    ];

    fn below(tracked: &TrackedFiles, path: &str) -> Vec<String> {
        tracked
            .at_or_below(Path::new(path))
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .collect()
    }

    #[test]
    fn tracked_files_are_the_ones_git_added_in_every_index_version() {
        for (init, version) in [
            (&["init", "-q"][..], "2"),
            (&["init", "-q"][..], "4"),
            (&["init", "-q", "--object-format=sha256"][..], "2"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path();
            git(root, init);
            for path in TRACKED {
                write(root, path);
            }
            git(root, &["add", "."]);
            git(root, &["update-index", "--index-version", version]);
            write(root, "untracked");

            let tracked = TrackedFiles::of(root).unwrap();

            for path in TRACKED {
                assert!(
                    tracked.contains(Path::new(path)),
                    "{init:?} v{version} {path}"
                );
            }
            assert!(!tracked.contains(Path::new("untracked")));
            assert_eq!(
                below(&tracked, "app"),
                [
                    "app/deeply/nested/folder/with/a/long/name/file.ts",
                    "app/index.ts",
                    "app/index.tsx"
                ]
            );
            assert_eq!(below(&tracked, "app/index.ts"), ["app/index.ts"]);
        }
    }

    #[test]
    fn a_linked_worktree_has_its_own_tracked_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("main");
        std::fs::create_dir(&root).unwrap();
        git(&root, &["init", "-q"]);
        write(&root, "a");
        git(&root, &["add", "."]);
        git(
            &root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "a",
            ],
        );
        let linked = directory.path().join("linked");
        git(&root, &["worktree", "add", "-q", linked.to_str().unwrap()]);
        write(&linked, "b");
        git(&linked, &["add", "b"]);

        assert!(TrackedFiles::of(&linked).unwrap().contains(Path::new("b")));
        assert!(!TrackedFiles::of(&root).unwrap().contains(Path::new("b")));
    }

    #[test]
    fn a_split_index_is_read_with_its_shared_part() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        for path in TRACKED {
            write(root, path);
        }
        git(root, &["add", "."]);
        git(root, &["update-index", "--split-index"]);
        write(root, "later");
        write(root, "a");
        std::fs::write(root.join("a"), "changed").unwrap();
        git(root, &["add", "later", "a"]);

        let tracked = TrackedFiles::of(root).unwrap();

        for path in TRACKED.iter().chain(&["later"]) {
            assert!(tracked.contains(Path::new(path)), "{path}");
        }
        assert!(!tracked.contains(Path::new("")));
        assert!(
            !tracked.has_contents_of(Path::new("a")),
            "the shared part may list files Git no longer tracks"
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_does_not_have_the_contents_of_a_link_it_tracks() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        write(root, "a");
        std::os::unix::fs::symlink("a", root.join("link")).unwrap();
        git(root, &["add", "."]);

        let tracked = TrackedFiles::of(root).unwrap();

        assert!(tracked.contains(Path::new("link")));
        assert!(!tracked.has_contents_of(Path::new("link")));
        assert!(tracked.has_contents_of(Path::new("a")));
    }

    #[test]
    fn an_index_that_ends_early_is_not_read() {
        let directory = tempfile::tempdir().unwrap();
        git(directory.path(), &["init", "-q"]);
        write(directory.path(), "a");
        git(directory.path(), &["add", "."]);
        let index = std::fs::read(directory.path().join(".git/index")).unwrap();

        assert!(parse(&index, 20).is_some());
        for len in 0..70 {
            assert!(parse(&index[..len], 20).is_none(), "{len}");
        }
    }
}
