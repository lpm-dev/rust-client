//! Which of a package's files a rule's `src` selects, and where `lpm add`
//! puts them, read from the package's file list instead of the disk.

use std::collections::BTreeSet;

/// The files a `src` selector names among `paths`, the package's files as
/// `/`-separated paths from its root, as `lpm add` reads the selector: an
/// exact path, `folder/**` for every file under a folder, or a `*` pattern
/// for the names directly in one folder. It matches no other pattern. A
/// match is spelled as `lpm add` spells it, with a pattern's folder as the
/// selector writes it, which [`destination`] takes off.
pub fn select_sources(selector: &str, paths: &BTreeSet<String>) -> Vec<String> {
    let selector = selector.replace('\\', "/");
    if !selector.contains('*') {
        let trimmed = selector.trim_start_matches("./");
        let (folder, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
        if name.is_empty() {
            return Vec::new();
        }
        let found = join(&normal_folder(folder), name);
        return if paths.contains(&found) {
            vec![if folder.is_empty() {
                name.to_string()
            } else {
                format!("{folder}/{name}")
            }]
        } else {
            Vec::new()
        };
    }
    if let Some(base) = selector.strip_suffix("/**") {
        if base.contains('*') {
            return Vec::new();
        }
        let folder = normal_folder(base);
        if folder.is_empty() {
            return paths.iter().cloned().collect();
        }
        let prefix = format!("{folder}/");
        return paths
            .range(prefix.clone()..)
            .take_while(|path| path.starts_with(&prefix))
            .cloned()
            .collect();
    }
    let (folder, pattern) = selector.rsplit_once('/').unwrap_or((".", &selector));
    if folder.contains('*') {
        return Vec::new();
    }
    let written = if folder == "." { "" } else { folder };
    let normal = normal_folder(folder);
    let prefix = if normal.is_empty() {
        String::new()
    } else {
        format!("{normal}/")
    };
    paths
        .range(prefix.clone()..)
        .take_while(|path| path.starts_with(&prefix))
        .filter_map(|path| {
            let name = &path[prefix.len()..];
            (!name.contains('/') && name_matches(pattern, name)).then(|| {
                if written.is_empty() {
                    name.to_string()
                } else {
                    format!("{written}/{name}")
                }
            })
        })
        .collect()
}

/// Whether `lpm add` copies the file at `path`, `/`-separated from the
/// package root, from a package with no `files` rules and no `lpm.source`:
/// every file but the package's manifests at any depth, its tests, its
/// authored skills, its LPM records, and `node_modules`, LPM state and git
/// folders. Names compare as the disk folds them.
pub fn fallback_copies(path: &str) -> bool {
    let listed_in = |name: &str, listed: &[&str]| {
        let folded = lpm_common::names::fold_name(name);
        listed
            .iter()
            .any(|candidate| folded.eq_ignore_ascii_case(candidate))
    };
    let state = ["node_modules", lpm_common::PROJECT_STATE_DIR];
    let segments: Vec<&str> = path.split('/').collect();
    let Some((file, folders)) = segments.split_last() else {
        return false;
    };
    if segments
        .iter()
        .any(|segment| listed_in(segment, &state) || lpm_common::names::is_git_dir_name(segment))
    {
        return false;
    }
    if folders
        .iter()
        .any(|folder| ["__tests__", "test", "tests"].contains(folder))
    {
        return false;
    }
    let is_record = |name: &str| {
        listed_in(name, lpm_common::project_state::PROJECT_RECORD_FILES)
            || listed_in(name, lpm_common::project_state::PROJECT_RECORD_DIRS)
    };
    match folders.first() {
        Some(root) if listed_in(root, &[AUTHORED_SKILLS_DIR]) || is_record(root) => false,
        Some(_) => !listed_in(file, &["package.json", "lpm.config.json"]),
        None => !listed_in(file, &["package.json", "lpm.config.json"]) && !is_record(file),
    }
}

/// The folder `lpm add` installs a package's own skills from, rather than
/// copying it as source.
const AUTHORED_SKILLS_DIR: &str = "lpm-skills";

/// `path` with `/` between folders, as a source package path reads on every
/// OS: Windows reads `\` as a separator. Borrows `path` when it has none.
pub fn with_forward_slashes(path: &str) -> std::borrow::Cow<'_, str> {
    if path.contains('\\') {
        std::borrow::Cow::Owned(path.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

/// Whether `path` starts with a Windows drive, such as `C:`.
pub fn starts_with_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Where `lpm add` puts a file a rule's `src` selected, relative to the
/// install directory: under `dest` without the pattern's folder for a
/// pattern, inside `dest` for one ending in `/`, at `dest` otherwise, and
/// at the file's own path without a `dest`. A `\` in any of them separates
/// folders, as Windows reads it, so the result uses `/` on every OS.
pub fn destination(selector: &str, dest: Option<&str>, source: &str) -> String {
    let Some(dest) = dest else {
        return with_forward_slashes(source).into_owned();
    };
    let dest = with_forward_slashes(dest);
    let selector = with_forward_slashes(selector);
    if selector.contains('*') {
        let source = with_forward_slashes(source);
        let base = selector
            .split('/')
            .take_while(|part| !part.contains('*'))
            .collect::<Vec<_>>()
            .join("/");
        let rest = source
            .strip_prefix(&base)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(&source);
        format!("{}/{rest}", dest.trim_end_matches('/'))
    } else if dest.ends_with('/') {
        let source = with_forward_slashes(source);
        let name = source.rsplit_once('/').map_or(&*source, |(_, name)| name);
        format!("{dest}{name}")
    } else {
        dest.into_owned()
    }
}

fn normal_folder(folder: &str) -> String {
    folder
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.to_string()
    } else {
        format!("{folder}/{name}")
    }
}

/// Matches a name against a pattern whose only wildcard is `*`.
pub(crate) fn name_matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == name[n] {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = n;
        } else if let Some(star_index) = star {
            retry += 1;
            n = retry;
            p = star_index + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|path| path.to_string()).collect()
    }

    #[test]
    fn selectors_name_an_exact_file_a_subtree_or_the_names_in_one_folder() {
        let files = paths(&[
            "README.md",
            "src/index.ts",
            "src/ui/a.tsx",
            "src/ui/b.css",
            "src/ui/deep/c.tsx",
        ]);

        assert_eq!(select_sources("src/index.ts", &files), ["src/index.ts"]);
        assert_eq!(select_sources("./src/index.ts", &files), ["src/index.ts"]);
        assert!(select_sources("src/missing.ts", &files).is_empty());
        assert_eq!(
            select_sources("src/ui/**", &files),
            ["src/ui/a.tsx", "src/ui/b.css", "src/ui/deep/c.tsx"]
        );
        assert_eq!(select_sources("src/ui/*.tsx", &files), ["src/ui/a.tsx"]);
        assert_eq!(select_sources("./src/ui/*.tsx", &files), ["./src/ui/a.tsx"]);
        assert_eq!(select_sources("*.md", &files), ["README.md"]);
        assert!(select_sources("src/*/a.tsx", &files).is_empty());
        assert!(select_sources("**/*.tsx", &files).is_empty());
    }

    #[test]
    fn destinations_follow_the_selector_and_dest() {
        assert_eq!(destination("cn.ts", None, "cn.ts"), "cn.ts");
        assert_eq!(destination("a/cn.ts", Some("lib/"), "a/cn.ts"), "lib/cn.ts");
        assert_eq!(destination("a/cn.ts", Some("x.ts"), "a/cn.ts"), "x.ts");
        assert_eq!(
            destination("src/ui/**", Some("ui"), "src/ui/deep/c.tsx"),
            "ui/deep/c.tsx"
        );
        assert_eq!(
            destination("src/*.ts", Some("lib/"), "src/a.ts"),
            "lib/a.ts"
        );
    }

    #[test]
    fn destinations_read_a_backslash_as_a_folder_separator() {
        assert_eq!(
            destination("src/button.tsx", Some("ui\\button.tsx"), "src/button.tsx"),
            "ui/button.tsx"
        );
        assert_eq!(
            destination("src/index.ts", Some("lib\\"), "src/index.ts"),
            "lib/index.ts"
        );
        assert_eq!(
            destination("src\\ui\\**", Some("ui\\"), "src/ui/deep/c.tsx"),
            "ui/deep/c.tsx"
        );
        assert_eq!(destination("src\\a.ts", None, "src\\a.ts"), "src/a.ts");
    }
}
