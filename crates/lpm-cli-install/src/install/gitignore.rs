use super::*;

/// Wipe whichever legacy linker-state subtree the project still has under
/// `node_modules/`.
///
/// Two legacy layouts exist:
///
/// - Pre-61.1 isolated wrapper root at `node_modules/.lpm/<seg>/`
///   (moved this to `<project>/.lpm/wrappers/`).
/// - Pre-symmetry hoisted state at `node_modules/.lpm-metadata.json`
///   plus `node_modules/.lpm/nested/` (hoisted-symmetry follow-up
///   moves these to `<project>/.lpm/hoisted/metadata.json` and
///   `<project>/.lpm/hoisted/nested/` respectively).
///
/// The freshness gate in [`crate::install_state::check_install_state`]
/// (and its mtime fast path in [`crate::install_state::try_mtime_fast_path`])
/// already forced the install pipeline to run when
/// [`lpm_linker::LayoutPaths::needs_layout_migration`] reports `true`
/// (which unions the per-mode predicates); this helper is the
/// corresponding wipe-and-rebuild side. Re-running the install at the
/// new locations rematerializes every package from the global store
/// — bounded by exactly one slow warm install per project (a
/// one-time cost the user incurs the first time they install on the
/// new binary).
///
/// **No rename-first attempt.** Cross-FS rename hazards (Linux
/// containers, network FS, EXDEV) outweigh the saved relink cost.
///
/// ** — migration notice modes.** Human-pretty mode prints one
/// line on stderr per legacy layout that needed migrating; JSON /
/// `--quiet` / non-TTY remain silent. Successful installs do not
/// start writing to stderr by default.
///
/// Idempotent: calling on a project without populated legacy state
/// is a no-op.
pub(super) fn migrate_legacy_wrapper_layout(project_dir: &Path, json_output: bool) {
    let layout = lpm_linker::LayoutPaths::for_project(project_dir);

    // Single union gate, mirroring the freshness check upstream.
    // When false (no legacy state, OR both legacy AND new state
    // populated mid-migration), this helper is a no-op so a normal
    // `lpm install` re-run can converge mid-migration projects
    // without an aggressive wipe.
    if !layout.needs_layout_migration() {
        return;
    }

    // Per-subtree probe and notice so a project that's only on one
    // of the two legacy layouts doesn't see the other layout's
    // message.
    //
    // The isolated branch gates on
    // `legacy_isolated_root_has_wrapper_segments()` (NOT on
    // `legacy_root.exists()`), because a hoisted-only legacy project
    // with transitive conflicts leaves a `node_modules/.lpm/nested/`
    // dir behind which makes the parent `.lpm/` exist. That's hoisted
    // state, not isolated, and gets cleaned up by the hoisted branch
    // of this helper. Without the wrapper-segment gate, the user
    // would see a spurious "migrating wrapper layout" notice for a
    // hoisted-only project. The corresponding wipe of the otherwise
    // empty `.lpm/` parent is left to the hoisted branch's
    // `remove_dir_all` of `hoisted_legacy_nested_root()`, which
    // collapses the empty parent on most platforms.

    let legacy_isolated_root = layout.isolated_legacy_wrapper_root();
    if layout.legacy_isolated_root_has_wrapper_segments() {
        if !json_output {
            output::info_line(crate::install_ui::terminal_line!(
                "migrating wrapper layout: {} → {}",
                install_ui::dim(&legacy_isolated_root.display().to_string()),
                install_ui::dim(&layout.isolated_wrapper_root().display().to_string()),
            ));
        }
        // Best-effort wipe — a permission error or partial wipe shows
        // up as a noisier-than-usual install (the new linker
        // materializes wrappers at the new location regardless of
        // what's in the legacy tree), but we don't want to abort the
        // install on legacy-state quirks.
        let _ = std::fs::remove_dir_all(&legacy_isolated_root);
    }

    let legacy_hoisted_metadata = layout.hoisted_legacy_metadata_path();
    if legacy_hoisted_metadata.exists() {
        if !json_output {
            output::info_line(crate::install_ui::terminal_line!(
                "migrating hoisted layout: {} → {}",
                install_ui::dim(&legacy_hoisted_metadata.display().to_string()),
                install_ui::dim(&layout.hoisted_metadata_path().display().to_string()),
            ));
        }
        // Wipe the metadata sidecar AND the nested fallback root.
        // The nested root is only populated when at least one
        // transitive conflict landed under a non-hoisted parent —
        // most projects don't have it, in which case the
        // `remove_dir_all` is a cheap no-op.
        let _ = std::fs::remove_file(&legacy_hoisted_metadata);
        let _ = std::fs::remove_dir_all(layout.hoisted_legacy_nested_root());
    }
}

pub(super) fn maintain_project_linker_layout(project_dir: &Path, json_output: bool) {
    migrate_legacy_wrapper_layout(project_dir, json_output);
    remove_legacy_gitignore_entries(project_dir, json_output);
    notify_if_git_root_gitignore_missing_lpm(project_dir, json_output);
}

/// Outcome of ensuring `.lpm/` is present in a `.gitignore` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitignoreUpdateStatus {
    Created,
    Updated,
    Unchanged,
    SkippedSymlink,
    SkippedUnsafe,
}

/// Outcome of inspecting `.gitignore` coverage for `.lpm/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootGitignoreCoverage {
    /// `.gitignore` covers `.lpm/`.
    Covered,
    /// `.gitignore` is absent or does not cover `.lpm/`.
    Missing,
    /// `.gitignore` is a symlink, which Git ignores (so it does not cover `.lpm/`).
    Symlink,
    /// `.gitignore` could not be inspected.
    Unreadable,
}

/// Trim trailing unescaped ASCII spaces per Git's `.gitignore` rule while
/// preserving leading whitespace (which Git treats as literal filename bytes).
fn trim_trailing_unescaped_spaces(mut slice: &[u8]) -> &[u8] {
    while slice.ends_with(b" ") {
        let before = &slice[..slice.len() - 1];
        let trailing_backslashes = before.iter().rev().take_while(|&&b| b == b'\\').count();
        if trailing_backslashes % 2 == 1 {
            break;
        }
        slice = before;
    }
    slice
}

#[derive(Clone, Copy)]
enum GitignoreScope<'a> {
    SameDir,
    Ancestor { rel_prefix: Option<&'a str> },
}

#[derive(Clone, Copy, Default)]
struct GitignoreLpmState {
    dir_excluded: bool,
    contents_excluded: bool,
}

impl GitignoreLpmState {
    fn is_covered(self) -> bool {
        self.dir_excluded || self.contents_excluded
    }
}

#[derive(Clone, Copy)]
enum GitignoreLpmRuleKind {
    Directory,
    Contents,
}

fn classify_relative_lpm_pattern(pattern: &[u8], rel_prefix: &str) -> Option<GitignoreLpmRuleKind> {
    let trimmed = pattern
        .strip_prefix(b"/")
        .or_else(|| pattern.strip_prefix(b"**/"))
        .unwrap_or(pattern);
    let rest = trimmed.strip_prefix(rel_prefix.as_bytes())?;
    match rest {
        b"/.lpm" | b"/.lpm/" => Some(GitignoreLpmRuleKind::Directory),
        b"/.lpm/*" | b"/.lpm/**" => Some(GitignoreLpmRuleKind::Contents),
        _ => None,
    }
}

fn gitignore_line_lpm_effect(
    raw_line: &[u8],
    scope: GitignoreScope<'_>,
) -> Option<(GitignoreLpmRuleKind, bool)> {
    let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    let line = trim_trailing_unescaped_spaces(line);
    if line.is_empty() || line.starts_with(b"#") {
        return None;
    }
    let (negated, pattern) = match line.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let unanchored = match pattern {
        b".lpm" | b".lpm/" | b"**/.lpm" | b"**/.lpm/" => Some(GitignoreLpmRuleKind::Directory),
        b"**/.lpm/*" | b"**/.lpm/**" => Some(GitignoreLpmRuleKind::Contents),
        _ => None,
    };
    let scoped = match scope {
        GitignoreScope::SameDir => match pattern {
            b"/.lpm" | b"/.lpm/" => Some(GitignoreLpmRuleKind::Directory),
            b".lpm/*" | b"/.lpm/*" | b".lpm/**" | b"/.lpm/**" => {
                Some(GitignoreLpmRuleKind::Contents)
            }
            _ => None,
        },
        GitignoreScope::Ancestor {
            rel_prefix: Some(prefix),
        } => classify_relative_lpm_pattern(pattern, prefix),
        GitignoreScope::Ancestor { rel_prefix: None } => None,
    };
    unanchored.or(scoped).map(|kind| (kind, !negated))
}

fn apply_gitignore_lpm_rules(
    content: &[u8],
    scope: GitignoreScope<'_>,
    state: &mut GitignoreLpmState,
) {
    let content = content.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(content);
    for raw_line in content.split(|&b| b == b'\n') {
        if let Some((kind, excluded)) = gitignore_line_lpm_effect(raw_line, scope) {
            match kind {
                GitignoreLpmRuleKind::Directory => state.dir_excluded = excluded,
                GitignoreLpmRuleKind::Contents => state.contents_excluded = excluded,
            }
        }
    }
}

/// Returns `true` when raw `.gitignore` bytes cover `.lpm/` (taking later
/// negation rules like `!.lpm/` into account). When `is_same_dir` is `false`
/// (an ancestor `.gitignore` above the project directory), anchored patterns
/// such as `/.lpm/` or `.lpm/*` do not match the subdirectory's `.lpm/`.
pub fn gitignore_covers_lpm_dir_bytes_scoped(content: &[u8], is_same_dir: bool) -> bool {
    let mut state = GitignoreLpmState::default();
    let scope = if is_same_dir {
        GitignoreScope::SameDir
    } else {
        GitignoreScope::Ancestor { rel_prefix: None }
    };
    apply_gitignore_lpm_rules(content, scope, &mut state);
    state.is_covered()
}

/// Returns `true` when raw `.gitignore` bytes in the same directory cover
/// `.lpm/` (taking later negation rules like `!.lpm/` into account). Operates
/// on raw bytes so non-UTF-8 lines elsewhere in `.gitignore` never fail parsing.
pub fn gitignore_covers_lpm_dir_bytes(content: &[u8]) -> bool {
    gitignore_covers_lpm_dir_bytes_scoped(content, true)
}

/// Returns `true` when `content` of a `.gitignore` in the same directory
/// covers `.lpm/` (taking later negation rules like `!.lpm/` into account).
pub fn gitignore_covers_lpm_dir(content: &str) -> bool {
    gitignore_covers_lpm_dir_bytes_scoped(content.as_bytes(), true)
}

/// Locate the owning Git repository root containing `start_dir` by walking
/// ancestors for a `.git` directory or worktree `.git` file (zero subprocesses).
pub fn find_git_repo_root(start_dir: &Path) -> Option<PathBuf> {
    let mut current = std::path::absolute(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    loop {
        if current.join(".git").symlink_metadata().is_ok() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

enum GitignoreRead {
    Bytes(Vec<u8>),
    Missing,
    Symlink,
    Unreadable,
}

fn read_gitignore_bytes_for_inspection(dir: &Path) -> GitignoreRead {
    let path = dir.join(".gitignore");
    match lpm_common::read_file_capped_unlinked(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok((content, _)) => GitignoreRead::Bytes(content),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => GitignoreRead::Missing,
        Err(_) => match std::fs::symlink_metadata(&path) {
            // Git ignores symlinked `.gitignore` files even when the target
            // stays inside the repository.
            Ok(meta) if lpm_common::is_symlink_or_junction(&meta) => GitignoreRead::Symlink,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => GitignoreRead::Missing,
            _ => GitignoreRead::Unreadable,
        },
    }
}

/// Inspect `<repo_root>/.gitignore` for `.lpm/` coverage. Symlinked `.gitignore`
/// files are reported as [`RootGitignoreCoverage::Symlink`] because Git ignores
/// them even when their target stays inside the repository.
pub fn inspect_root_gitignore_coverage(repo_root: &Path) -> RootGitignoreCoverage {
    match read_gitignore_bytes_for_inspection(repo_root) {
        GitignoreRead::Bytes(content) => {
            if gitignore_covers_lpm_dir_bytes_scoped(&content, true) {
                RootGitignoreCoverage::Covered
            } else {
                RootGitignoreCoverage::Missing
            }
        }
        GitignoreRead::Missing => RootGitignoreCoverage::Missing,
        GitignoreRead::Symlink => RootGitignoreCoverage::Symlink,
        GitignoreRead::Unreadable => RootGitignoreCoverage::Unreadable,
    }
}

/// Returns `true` when `<repo_root>/.gitignore` is a regular file covering `.lpm/`.
pub fn root_gitignore_covers_lpm(repo_root: &Path) -> bool {
    inspect_root_gitignore_coverage(repo_root) == RootGitignoreCoverage::Covered
}

fn relative_posix_path(ancestor: &Path, descendant: &Path) -> Option<String> {
    let rel = descendant.strip_prefix(ancestor).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Inspect `.gitignore` coverage for `project_dir/.lpm/` across `project_dir`
/// and all ancestor directories up to the owning Git repository root in Git's
/// top-down precedence order (respecting anchored root rules, project-specific
/// ancestor negations like `!packages/a/.lpm/`, and Git's refusal to follow
/// symlinked `.gitignore` files).
pub fn inspect_project_gitignore_coverage(project_dir: &Path) -> RootGitignoreCoverage {
    let abs_project =
        std::path::absolute(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let stop_dir = find_git_repo_root(&abs_project).unwrap_or_else(|| abs_project.clone());
    let mut dirs = Vec::new();
    let mut current = abs_project.clone();
    loop {
        dirs.push(current.clone());
        if current == stop_dir || !current.pop() {
            break;
        }
    }
    dirs.reverse();

    let mut state = GitignoreLpmState::default();
    let mut saw_symlink = false;
    let mut saw_unreadable = false;
    for dir in dirs {
        let rel_prefix = relative_posix_path(&dir, &abs_project);
        let scope = match rel_prefix.as_deref() {
            None => GitignoreScope::SameDir,
            Some(prefix) => GitignoreScope::Ancestor {
                rel_prefix: Some(prefix),
            },
        };
        match read_gitignore_bytes_for_inspection(&dir) {
            GitignoreRead::Bytes(content) => {
                apply_gitignore_lpm_rules(&content, scope, &mut state);
            }
            GitignoreRead::Symlink => saw_symlink = true,
            GitignoreRead::Unreadable => saw_unreadable = true,
            GitignoreRead::Missing => {}
        }
    }
    if state.is_covered() {
        RootGitignoreCoverage::Covered
    } else if saw_unreadable {
        RootGitignoreCoverage::Unreadable
    } else if saw_symlink {
        RootGitignoreCoverage::Symlink
    } else {
        RootGitignoreCoverage::Missing
    }
}

/// Returns `true` when `project_dir/.lpm/` is covered by regular `.gitignore`
/// rules in `project_dir` or any ancestor directory up to the owning Git
/// repository root.
pub fn project_lpm_covered_by_gitignore(project_dir: &Path) -> bool {
    inspect_project_gitignore_coverage(project_dir) == RootGitignoreCoverage::Covered
}

fn is_nofollow_symlink_open_error(err: &std::io::Error, path: &Path) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    #[cfg(not(unix))]
    let _ = err;
    std::fs::symlink_metadata(path).is_ok_and(|meta| lpm_common::is_symlink_or_junction(&meta))
}

/// Ensure `<root_dir>/.gitignore` lists `.lpm/`, creating the file or appending
/// a single `.lpm/` line while preserving existing formatting, line endings,
/// and non-UTF-8 bytes. Symlinked, non-regular, or hardlinked `.gitignore`
/// files are left untouched.
pub fn ensure_gitignore_ignores_lpm(root_dir: &Path) -> Result<GitignoreUpdateStatus, LpmError> {
    let path = root_dir.join(".gitignore");
    let file = match lpm_common::open_nofollow(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(&path)
                .is_ok_and(|meta| lpm_common::is_symlink_or_junction(&meta))
            {
                return Ok(GitignoreUpdateStatus::SkippedSymlink);
            }
            lpm_common::write_file_atomic(&path, b".lpm/\n").map_err(LpmError::Io)?;
            return Ok(GitignoreUpdateStatus::Created);
        }
        Err(err) if is_nofollow_symlink_open_error(&err, &path) => {
            return Ok(GitignoreUpdateStatus::SkippedSymlink);
        }
        Err(err) => {
            if std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file()) {
                return Ok(GitignoreUpdateStatus::SkippedUnsafe);
            }
            return Err(LpmError::Io(err));
        }
    };

    let meta = file.metadata().map_err(LpmError::Io)?;
    if lpm_common::is_symlink_or_junction(&meta) {
        return Ok(GitignoreUpdateStatus::SkippedSymlink);
    }
    if !meta.is_file() {
        return Ok(GitignoreUpdateStatus::SkippedUnsafe);
    }
    if lpm_common::link_count(&file).map_err(LpmError::Io)? != 1 {
        return Ok(GitignoreUpdateStatus::SkippedUnsafe);
    }

    let (mut bytes, _) = lpm_common::read_file_capped_from_open_file(
        file,
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|err| LpmError::Io(std::io::Error::other(err.to_string())))?;

    if gitignore_covers_lpm_dir_bytes(&bytes) {
        return Ok(GitignoreUpdateStatus::Unchanged);
    }

    let eol: &[u8] = if bytes.windows(2).any(|w| w == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.extend_from_slice(eol);
    }
    bytes.extend_from_slice(b".lpm/");
    bytes.extend_from_slice(eol);
    lpm_common::write_file_atomic(&path, &bytes).map_err(LpmError::Io)?;
    Ok(GitignoreUpdateStatus::Updated)
}

fn is_deploy_output_dir(project_dir: &Path) -> bool {
    lpm_common::read_file_capped(
        &project_dir
            .join(lpm_common::PROJECT_STATE_DIR)
            .join(lpm_common::project_state::PROJECT_STATE_IGNORE_FILE),
        64 * 1024,
    )
    .is_ok_and(|existing| lpm_common::project_state::is_deploy_output_state_ignore(&existing))
}

static NOTIFIED_GITIGNORE_ROOTS: std::sync::OnceLock<std::sync::Mutex<HashSet<PathBuf>>> =
    std::sync::OnceLock::new();

/// Emit one concise notice on install when inside a Git repository whose
/// `.gitignore` rules do not cover `project_dir/.lpm/`. Deduplicated per
/// repository root once a notice is emitted so a covered workspace member does
/// not suppress notices for an uncovered sibling, while subsequent uncovered
/// targets skip redundant reads. Never mutates `.gitignore`.
pub(super) fn notify_if_git_root_gitignore_missing_lpm(project_dir: &Path, json_output: bool) {
    if json_output || is_deploy_output_dir(project_dir) {
        return;
    }
    let Some(repo_root) = find_git_repo_root(project_dir) else {
        return;
    };
    let canonical_root = std::fs::canonicalize(&repo_root).unwrap_or_else(|_| repo_root.clone());
    let already_notified = NOTIFIED_GITIGNORE_ROOTS
        .get_or_init(|| std::sync::Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&canonical_root);
    if already_notified {
        return;
    }
    match inspect_project_gitignore_coverage(project_dir) {
        RootGitignoreCoverage::Missing => {
            let first = NOTIFIED_GITIGNORE_ROOTS
                .get_or_init(|| std::sync::Mutex::new(HashSet::new()))
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(canonical_root);
            if first {
                output::info_line(crate::install_ui::terminal_line!(
                    "note: .gitignore does not ignore .lpm/ — add `.lpm/` so formatters like Prettier skip LPM state files"
                ));
            }
        }
        RootGitignoreCoverage::Symlink => {
            let first = NOTIFIED_GITIGNORE_ROOTS
                .get_or_init(|| std::sync::Mutex::new(HashSet::new()))
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(canonical_root);
            if first {
                output::info_line(crate::install_ui::terminal_line!(
                    "note: .gitignore is a symlink (which Git ignores) — use a regular .gitignore containing `.lpm/` so Git and formatters skip LPM state files"
                ));
            }
        }
        RootGitignoreCoverage::Covered | RootGitignoreCoverage::Unreadable => {}
    }
}

/// The comment and entry pairs `lpm install` and `lpm add` appended to the
/// project's `.gitignore` before `.lpm` kept itself out of git
/// ([`lpm_common::project_state`]), as they wrote them: with the comment
/// they used when appending, or the shorter one when they created the file.
const LEGACY_GITIGNORE_BLOCKS: [(&[u8], &[u8]); 6] = [
    (b"# LPM wrapper tree (auto-generated)", b".lpm/wrappers/"),
    (b"# LPM wrapper tree", b".lpm/wrappers/"),
    (b"# LPM hoisted state (auto-generated)", b".lpm/hoisted/"),
    (b"# LPM hoisted state", b".lpm/hoisted/"),
    (b"# LPM Agent Skills (auto-generated)", b".lpm/skills/"),
    (b"# LPM Agent Skills", b".lpm/skills/"),
];

/// Removes the blocks in [`LEGACY_GITIGNORE_BLOCKS`] from the project's
/// `.gitignore`, with the blank line an append put before each, and the
/// file itself when nothing else is left in it. Anything else in the file,
/// including the same entries written another way, stays. A `.gitignore`
/// that is a link or not a regular file is left alone.
pub(super) fn remove_legacy_gitignore_entries(project_dir: &Path, json_output: bool) {
    let path = project_dir.join(".gitignore");
    match lpm_common::project_secret::rewrite_ignore_file(&path, without_legacy_gitignore_blocks) {
        Ok(lpm_common::project_secret::IgnoreRewrite::Unchanged) => {}
        Ok(_) if !json_output => output::info_line(crate::install_ui::terminal_line!(
            "removed LPM's old entries from {} — .lpm/ now keeps itself out of git",
            install_ui::dim(&path.display().to_string()),
        )),
        Ok(_) => {}
        Err(error) => tracing::warn!(
            path = %path.display(),
            %error,
            "failed to remove LPM's old .gitignore entries"
        ),
    }
}

/// The `.gitignore` bytes without [`LEGACY_GITIGNORE_BLOCKS`], or `None`
/// when it holds none of them.
pub(super) fn without_legacy_gitignore_blocks(content: &[u8]) -> Option<Vec<u8>> {
    let lines: Vec<&[u8]> = content.split_inclusive(|byte| *byte == b'\n').collect();
    let text = |line: &[u8]| -> Vec<u8> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        line.strip_suffix(b"\r").unwrap_or(line).to_vec()
    };
    let mut kept: Vec<&[u8]> = Vec::with_capacity(lines.len());
    let mut removed = false;
    let mut index = 0;
    while index < lines.len() {
        let comment = text(lines[index]);
        let entry = lines.get(index + 1).map(|line| text(line));
        let is_block = LEGACY_GITIGNORE_BLOCKS
            .iter()
            .any(|(block_comment, block_entry)| {
                comment == *block_comment && entry.as_deref() == Some(*block_entry)
            });
        if is_block {
            if kept.last().is_some_and(|line| text(line).is_empty()) {
                kept.pop();
            }
            removed = true;
            index += 2;
        } else {
            kept.push(lines[index]);
            index += 1;
        }
    }
    removed.then(|| kept.concat())
}

//: `read_auto_build_config` was removed as part of
// consolidating script-config reads into
// `crate::script_policy_config::ScriptPolicyConfig`. Callers now
// access `.auto_build` on the loader's return value. Equivalent test
// coverage lives in `script_policy_config::tests`.
