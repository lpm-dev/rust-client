use std::path::Path;

/// Token produced when folding a literal path/glob run for case- and
/// normalization-insensitive filesystems (macOS APFS, Windows NTFS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldedGlobChar {
    Literal(char),
    Wildcard,
}

/// Folds a literal path or glob run with NFKC input normalization, full Unicode
/// case folding (`to_lowercase` -> `to_uppercase` -> `to_lowercase`), and NFKD
/// output normalization, widening only Turkish dotted/dotless `İ`/`ı` to
/// [`FoldedGlobChar::Wildcard`] so unrelated non-Latin scripts remain disjoint
/// while APFS/NTFS aliases (`Σ`/`ς`, `ß`/`ss`, `ſ`/`s`, `µ`/`μ`, `ﬁ`/`fi`,
/// NFC/NFD, and prefix globs like `re*` vs `résumé`) match consistently.
pub fn fold_case_insensitive_literal(text: &str) -> Vec<FoldedGlobChar> {
    if text.is_ascii() {
        return text
            .chars()
            .map(|c| FoldedGlobChar::Literal(c.to_ascii_lowercase()))
            .collect();
    }
    use unicode_normalization::UnicodeNormalization as _;
    let mut out = Vec::with_capacity(text.len());
    let mut buf = String::with_capacity(text.len());
    let flush_buf = |buf: &mut String, out: &mut Vec<FoldedGlobChar>| {
        if buf.is_empty() {
            return;
        }
        for c in buf.nfkd() {
            out.push(FoldedGlobChar::Literal(c));
        }
        buf.clear();
    };
    for c in text.nfkc() {
        if matches!(c, '\u{0130}' | '\u{0131}') {
            flush_buf(&mut buf, &mut out);
            if !matches!(out.last(), Some(FoldedGlobChar::Wildcard)) {
                out.push(FoldedGlobChar::Wildcard);
            }
            continue;
        }
        for lower in c.to_lowercase() {
            for upper in lower.to_uppercase() {
                for folded in upper.to_lowercase() {
                    buf.push(folded);
                }
            }
        }
    }
    flush_buf(&mut buf, &mut out);
    out
}

/// Validate a project-relative glob used for task cache inputs or outputs.
pub fn validate_project_glob(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("glob must not be empty".into());
    }
    if pattern.contains('\0') {
        return Err("null bytes are not allowed".into());
    }
    let normalized = pattern.replace('\\', "/");
    if normalized == ".."
        || normalized.starts_with("../")
        || normalized.ends_with("/..")
        || normalized.contains("/../")
    {
        return Err("path traversal is not allowed".into());
    }
    if normalized.starts_with('/') {
        return Err("absolute paths are not allowed".into());
    }
    if normalized.len() >= 2 {
        let bytes = normalized.as_bytes();
        if bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err("absolute paths are not allowed".into());
        }
    }
    glob::Pattern::new(pattern)
        .map(|_| ())
        .map_err(|error| format!("invalid glob: {error}"))
}

/// Join a validated relative glob to a project path without interpreting
/// metacharacters that occur in the project path itself. The path's prefix
/// and root stay as they are, as `glob` reads them literally: escaped, the
/// `\\?\C:` that `canonicalize` gives on Windows would name a UNC share.
///
/// Standalone `.` segments are stripped so dot-relative globs like `./src/**`
/// work under Windows verbatim `\\?\` paths (which disable `.` normalization),
/// while a trailing `.` segment after another segment keeps a trailing
/// separator so directory-only globs like `dist/*/.` match only directories.
pub fn rooted_project_glob(project_dir: &Path, pattern: &str) -> String {
    use std::path::{Component, MAIN_SEPARATOR};

    let mut rooted = String::new();
    for component in project_dir.components() {
        match component {
            Component::Prefix(prefix) => rooted.push_str(&prefix.as_os_str().to_string_lossy()),
            Component::RootDir => rooted.push(MAIN_SEPARATOR),
            name => {
                if !rooted.is_empty() && !rooted.ends_with(MAIN_SEPARATOR) {
                    rooted.push(MAIN_SEPARATOR);
                }
                rooted.push_str(&glob::Pattern::escape(&name.as_os_str().to_string_lossy()));
            }
        }
    }
    let is_sep = |c: char| c == '/' || (cfg!(windows) && c == '\\');
    let mut trailing_sep = pattern.chars().next_back().is_some_and(is_sep);
    let mut pushed_segment = false;
    let mut stripped_terminal_dot = false;
    for segment in pattern.split(is_sep) {
        if segment.is_empty() {
            continue;
        }
        if segment == "." {
            stripped_terminal_dot = true;
            continue;
        }
        stripped_terminal_dot = false;
        if !rooted.is_empty() && !rooted.ends_with(MAIN_SEPARATOR) {
            rooted.push(MAIN_SEPARATOR);
        }
        rooted.push_str(segment);
        pushed_segment = true;
    }
    if stripped_terminal_dot {
        trailing_sep = true;
    }
    if trailing_sep && pushed_segment && !rooted.ends_with(MAIN_SEPARATOR) {
        rooted.push(MAIN_SEPARATOR);
    }
    rooted
}

/// The path `glob` walks for `project_dir`, which its matches start with:
/// `project_dir`, but a verbatim UNC path, which `canonicalize` gives on
/// Windows for a network share or a drive mapped to one, as
/// `\\server\share\...`, since `glob` reads nothing under a verbatim path
/// but a drive's.
pub fn project_glob_root(project_dir: &Path) -> std::borrow::Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};

        let mut components = project_dir.components();
        if let Some(Component::Prefix(prefix)) = components.next()
            && let Prefix::VerbatimUNC(server, share) = prefix.kind()
        {
            let mut root = std::ffi::OsString::from(r"\\");
            root.push(server);
            root.push(r"\");
            root.push(share);
            let mut path = std::path::PathBuf::from(root);
            path.extend(components);
            return std::borrow::Cow::Owned(path);
        }
    }
    std::borrow::Cow::Borrowed(project_dir)
}

#[cfg(test)]
mod tests {
    use super::{rooted_project_glob, validate_project_glob};
    use std::path::Path;

    #[test]
    fn project_glob_rejects_invalid_syntax() {
        assert!(validate_project_glob("[").is_err());
    }

    #[test]
    fn project_glob_rejects_empty_and_null_patterns() {
        for pattern in ["", "dist/\0value"] {
            assert!(
                validate_project_glob(pattern).is_err(),
                "invalid project glob was accepted: {pattern:?}"
            );
        }
    }

    #[test]
    fn project_glob_rejects_relative_and_absolute_escape() {
        for pattern in [
            "../secret",
            "dist/../secret",
            "/etc/passwd",
            "C:relative\\file",
            "C:\\temp\\file",
        ] {
            assert!(
                validate_project_glob(pattern).is_err(),
                "unsafe project glob was accepted: {pattern}"
            );
        }
    }

    #[test]
    fn project_glob_accepts_portable_relative_patterns() {
        for pattern in ["dist/**", "src/**/*.{js,ts}", "*.config.js"] {
            assert!(
                validate_project_glob(pattern).is_ok(),
                "valid project glob was rejected: {pattern}"
            );
        }
    }

    #[test]
    fn backslash_tree_globs_follow_platform_separator_validation_and_reject_unsafe_paths() {
        for unsafe_pat in [r"\**", r"..\dist\**", r"C:\dist\**"] {
            assert!(
                validate_project_glob(unsafe_pat).is_err(),
                "unsafe backslash glob was accepted: {unsafe_pat:?}"
            );
        }
        #[cfg(unix)]
        for win_pat in [r"dist\**", r"src\lib\**", r".\**", r".\**\*"] {
            assert!(
                validate_project_glob(win_pat).is_err(),
                "Unix validate_project_glob must reject backslash tree glob: {win_pat:?}"
            );
        }
        #[cfg(windows)]
        for win_pat in [r"dist\**", r"src\lib\**", r".\**", r".\**\*"] {
            assert!(
                validate_project_glob(win_pat).is_ok(),
                "Windows validate_project_glob must accept native backslash tree glob: {win_pat:?}"
            );
        }
    }

    #[test]
    fn a_canonical_project_path_is_globbed_where_it_is() {
        use super::project_glob_root;

        let dir = tempfile::tempdir().unwrap();
        // `\\?\C:\...` on Windows, with a name that holds a glob metacharacter.
        let project = std::fs::canonicalize(dir.path()).unwrap().join("pro[j]");
        std::fs::create_dir_all(project.join("dist")).unwrap();
        std::fs::write(project.join("dist/value.js"), "1").unwrap();
        let root = project_glob_root(&project);

        // `**` matches directories only; task outputs add `/*` for files.
        let matched: Vec<_> = glob::glob(&rooted_project_glob(&root, "dist/**/*"))
            .unwrap()
            .map(Result::unwrap)
            .collect();

        let expected = Path::new("dist").join("value.js");
        assert!(
            matched
                .iter()
                .any(|entry| entry.strip_prefix(&root).ok() == Some(expected.as_path())),
            "{matched:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_verbatim_share_is_globbed_by_its_share_name() {
        use super::project_glob_root;

        assert_eq!(
            project_glob_root(Path::new(r"\\?\UNC\server\share\project")),
            Path::new(r"\\server\share\project")
        );
        assert_eq!(
            project_glob_root(Path::new(r"\\?\C:\project")),
            Path::new(r"\\?\C:\project")
        );
    }

    #[test]
    fn rooted_glob_escapes_metacharacters_in_project_path() {
        let rooted = rooted_project_glob(Path::new("project[abc]"), "dist/**");
        let pattern = glob::Pattern::new(&rooted).unwrap();
        assert!(pattern.matches_path(&Path::new("project[abc]").join("dist/value.js")));
        assert!(!pattern.matches_path(&Path::new("projecta").join("dist/value.js")));
    }

    #[test]
    fn a_canonical_project_path_accepts_dot_relative_globs() {
        use super::project_glob_root;

        let dir = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/index.js"), "1").unwrap();
        let root = project_glob_root(&project);

        let matched: Vec<_> = glob::glob(&rooted_project_glob(&root, "./src/**/*"))
            .unwrap()
            .map(Result::unwrap)
            .collect();

        let expected = Path::new("src").join("index.js");
        assert!(
            matched
                .iter()
                .any(|entry| entry.strip_prefix(&root).ok() == Some(expected.as_path())),
            "{matched:?}"
        );
    }

    #[test]
    fn rooted_glob_strips_curdir_segments_without_touching_dotfiles() {
        use std::path::MAIN_SEPARATOR;

        let sep = MAIN_SEPARATOR;
        assert_eq!(
            rooted_project_glob(Path::new("project"), "./src/**"),
            format!("project{sep}src{sep}**")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), "././src/./*.js"),
            format!("project{sep}src{sep}*.js")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), ".env"),
            format!("project{sep}.env")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), "./.github/**"),
            format!("project{sep}.github{sep}**")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), "..foo/bar"),
            format!("project{sep}..foo{sep}bar")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), "./dist/"),
            format!("project{sep}dist{sep}")
        );
        assert_eq!(
            rooted_project_glob(Path::new("project"), "dist/*/."),
            format!("project{sep}dist{sep}*{sep}")
        );
        assert_eq!(rooted_project_glob(Path::new("project"), "."), "project");
        assert_eq!(rooted_project_glob(Path::new("project"), "./"), "project");
    }

    #[cfg(windows)]
    #[test]
    fn rooted_glob_strips_windows_backslash_curdir_and_preserves_verbatim_prefix() {
        assert_eq!(
            rooted_project_glob(Path::new(r"\\?\C:\project"), r".\src\**"),
            r"\\?\C:\project\src\**"
        );
        assert_eq!(
            rooted_project_glob(Path::new(r"\\server\share\project"), r".\dist\*\."),
            r"\\server\share\project\dist\*\"
        );
    }

    #[test]
    fn rooted_glob_terminal_curdir_preserves_directory_only_matching() {
        use super::project_glob_root;

        let dir = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(project.join("dist/sub")).unwrap();
        std::fs::write(project.join("dist/a.js"), "1").unwrap();
        std::fs::write(project.join("dist/.file"), "1").unwrap();
        let root = project_glob_root(&project);

        let matched: Vec<_> = glob::glob(&rooted_project_glob(&root, "dist/*/."))
            .unwrap()
            .map(Result::unwrap)
            .collect();

        assert!(
            matched.iter().all(|entry| entry.is_dir()),
            "dist/*/. must only match directories, got {matched:?}"
        );
        assert!(
            matched
                .iter()
                .any(|entry| entry.strip_prefix(&root).ok() == Some(Path::new("dist/sub"))),
            "dist/*/. should match dist/sub, got {matched:?}"
        );
    }
}
