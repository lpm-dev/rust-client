//! Git-based change detection for `--affected`.
//!
//! Shells out to `git diff` to find changed files, then maps them to
//! workspace members by directory path (with proper boundary checking).

use crate::graph::WorkspaceGraph;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Typed error for git-based `--affected` change detection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AffectedError {
    /// The requested base ref does not exist in this repository (e.g., repo
    /// uses `master` instead of `main`, or shallow clone hasn't fetched it).
    #[error("git base ref '{base_ref}' not found: {detail}")]
    BaseRefNotFound { base_ref: String, detail: String },

    /// Any other git, pattern, or path error.
    #[error("{0}")]
    Other(String),
}

/// Options for git-based workspace change detection.
#[derive(Debug, Clone, Copy, Default)]
pub struct AffectedOptions<'a> {
    pub changed_files_ignore_patterns: &'a [String],
    pub test_patterns: &'a [String],
}

/// Directly changed workspace members partitioned by whether their changed
/// files are source changes or test-only changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AffectedSets {
    pub source_changed: HashSet<usize>,
    pub test_only_changed: HashSet<usize>,
}

impl AffectedSets {
    pub fn is_empty(&self) -> bool {
        self.source_changed.is_empty() && self.test_only_changed.is_empty()
    }

    pub fn directly_changed(&self) -> HashSet<usize> {
        let mut changed =
            HashSet::with_capacity(self.source_changed.len() + self.test_only_changed.len());
        changed.extend(self.source_changed.iter().copied());
        changed.extend(self.test_only_changed.iter().copied());
        changed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeType {
    Source,
    Test,
}

/// Find workspace members **directly** changed since a base ref.
///
/// Returns indices into the workspace graph of packages whose own files
/// changed (or, for root-level changes outside any package directory, ALL
/// packages — because workspace config files conceptually touch every member).
///
/// **Does NOT include transitive dependents.** For the legacy "directly
/// changed plus dependents" behavior, use [`find_affected`].
///
/// Consumed by the filter engine's `[git-ref]` atom (closure operators
/// like `...[main]` add the dependents step explicitly).
pub fn find_affected_direct_only(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
) -> Result<HashSet<usize>, AffectedError> {
    find_affected_direct_only_with_options(
        graph,
        workspace_root,
        base_ref,
        AffectedOptions::default(),
    )
}

/// Find directly changed workspace members with explicit git-diff options.
pub fn find_affected_direct_only_with_options(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
    options: AffectedOptions<'_>,
) -> Result<HashSet<usize>, AffectedError> {
    Ok(
        find_affected_direct_sets_with_options(graph, workspace_root, base_ref, options)?
            .directly_changed(),
    )
}

/// Find directly changed workspace members, partitioned into source and
/// test-only changes according to `test_patterns`.
pub fn find_affected_direct_sets_with_options(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
    options: AffectedOptions<'_>,
) -> Result<AffectedSets, AffectedError> {
    let changed_files = git_diff_files(workspace_root, base_ref)?;
    let changed_files =
        filter_ignored_changed_files(changed_files, options.changed_files_ignore_patterns)
            .map_err(AffectedError::Other)?;

    if changed_files.is_empty() {
        return Ok(AffectedSets::default());
    }

    let test_matcher =
        compile_changed_files_test_patterns(options.test_patterns).map_err(AffectedError::Other)?;

    // Index non-empty member relative paths for O(F * depth) ancestor lookup.
    let mut members_by_rel: HashMap<&Path, Vec<usize>> =
        HashMap::with_capacity(graph.members.len());
    for (idx, member) in graph.members.iter().enumerate() {
        let member_rel = member
            .path
            .strip_prefix(workspace_root)
            .unwrap_or(&member.path);
        if !member_rel.as_os_str().is_empty() {
            members_by_rel.entry(member_rel).or_default().push(idx);
        }
    }

    // Map changed files to workspace members
    let mut directly_changed = AffectedSets::default();
    let mut root_change_type: Option<ChangeType> = None;

    for file in &changed_files {
        let change_type = classify_changed_file(file, test_matcher.as_ref());
        let mut matched_any = false;

        for ancestor in file.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if let Some(indices) = members_by_rel.get(ancestor) {
                for &idx in indices {
                    record_change(&mut directly_changed, idx, change_type);
                }
                matched_any = true;
            }
        }

        // If file didn't match any member, it's a root-level change
        // (e.g., package.json, tsconfig.json, workspace config). Root-level
        // changes are treated as touching ALL members directly — workspace
        // config conceptually applies to every member.
        if !matched_any {
            record_root_change(&mut root_change_type, change_type);
        }
    }

    match root_change_type {
        Some(ChangeType::Source) => {
            directly_changed.source_changed = (0..graph.members.len()).collect();
            directly_changed.test_only_changed.clear();
        }
        Some(ChangeType::Test) => {
            for idx in 0..graph.members.len() {
                record_change(&mut directly_changed, idx, ChangeType::Test);
            }
        }
        None => {}
    }

    Ok(directly_changed)
}

/// Find workspace members affected by changes since a base ref.
///
/// Returns indices into the workspace graph of directly changed packages
/// **plus their transitive dependents**. This is the `--affected`
/// CLI flag's behavior.
///
/// For the directly-changed-only set without dependents expansion, use
/// [`find_affected_direct_only`].
pub fn find_affected(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
) -> Result<HashSet<usize>, AffectedError> {
    find_affected_with_options(graph, workspace_root, base_ref, AffectedOptions::default())
}

/// Find affected workspace members (including non-ignored untracked files)
/// along with whether any non-ignored root-level file outside member directories
/// changed.
pub fn find_affected_including_untracked_with_options(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
    options: AffectedOptions<'_>,
) -> Result<(HashSet<usize>, bool), AffectedError> {
    let mut changed_files = git_diff_files(workspace_root, base_ref)?;
    changed_files.extend(git_untracked_files(workspace_root).map_err(AffectedError::Other)?);
    let changed_files =
        filter_ignored_changed_files(changed_files, options.changed_files_ignore_patterns)
            .map_err(AffectedError::Other)?;

    if changed_files.is_empty() {
        return Ok((HashSet::new(), false));
    }

    let test_matcher =
        compile_changed_files_test_patterns(options.test_patterns).map_err(AffectedError::Other)?;

    let mut members_by_rel: HashMap<&Path, Vec<usize>> =
        HashMap::with_capacity(graph.members.len());
    for (idx, member) in graph.members.iter().enumerate() {
        let member_rel = member
            .path
            .strip_prefix(workspace_root)
            .unwrap_or(&member.path);
        if !member_rel.as_os_str().is_empty() {
            members_by_rel.entry(member_rel).or_default().push(idx);
        }
    }

    let mut directly_changed = AffectedSets::default();
    let mut root_change_type: Option<ChangeType> = None;

    for file in &changed_files {
        let change_type = classify_changed_file(file, test_matcher.as_ref());
        let mut matched_any = false;

        for ancestor in file.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if let Some(indices) = members_by_rel.get(ancestor) {
                for &idx in indices {
                    record_change(&mut directly_changed, idx, change_type);
                }
                matched_any = true;
            }
        }

        if !matched_any {
            record_root_change(&mut root_change_type, change_type);
        }
    }

    let root_changed = root_change_type.is_some();
    match root_change_type {
        Some(ChangeType::Source) => {
            directly_changed.source_changed = (0..graph.members.len()).collect();
            directly_changed.test_only_changed.clear();
        }
        Some(ChangeType::Test) => {
            for idx in 0..graph.members.len() {
                record_change(&mut directly_changed, idx, ChangeType::Test);
            }
        }
        None => {}
    }

    if directly_changed.is_empty() {
        return Ok((HashSet::new(), root_changed));
    }

    let mut all_affected = directly_changed.directly_changed();
    if directly_changed.source_changed.is_empty()
        || directly_changed.source_changed.len() == graph.members.len()
    {
        return Ok((all_affected, root_changed));
    }

    let mut visited = vec![false; graph.members.len()];
    let mut queue: VecDeque<usize> = VecDeque::with_capacity(directly_changed.source_changed.len());
    for &idx in &directly_changed.source_changed {
        if !visited[idx] {
            visited[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(node) = queue.pop_front() {
        for &dep in &graph.reverse_edges[node] {
            if !visited[dep] {
                visited[dep] = true;
                all_affected.insert(dep);
                queue.push_back(dep);
            }
        }
    }

    Ok((all_affected, root_changed))
}

fn git_command(repo_dir: &Path) -> Command {
    git_command_with(repo_dir, std::ffi::OsStr::new("git"))
}

fn git_command_with(repo_dir: &Path, program: &std::ffi::OsStr) -> Command {
    let mut cmd = Command::new(program);
    cmd.arg("--no-optional-locks")
        .current_dir(repo_dir)
        .env("LC_ALL", "C");
    cmd
}

fn git_untracked_files(repo_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let output = git_command(repo_dir)
        .args(["ls-files", "--others", "--exclude-standard", "-z"])
        .output()
        .map_err(|e| format!("failed to run git ls-files: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git ls-files failed: {stderr}"));
    }
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(git_path)
        .collect()
}

/// Find affected workspace members with explicit git-diff options.
pub fn find_affected_with_options(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
    options: AffectedOptions<'_>,
) -> Result<HashSet<usize>, AffectedError> {
    let directly_changed =
        find_affected_direct_sets_with_options(graph, workspace_root, base_ref, options)?;

    if directly_changed.is_empty() {
        return Ok(HashSet::new());
    }

    let mut all_affected = directly_changed.directly_changed();

    if directly_changed.source_changed.is_empty() {
        return Ok(all_affected);
    }

    // Optimization: if direct-only already returned every member (root-level
    // change short-circuit, or every member happens to have changed), expanding
    // transitive dependents can only return members already in the set, so
    // skip the O(V*(V+E)) traversal.
    if directly_changed.source_changed.len() == graph.members.len() {
        return Ok(all_affected);
    }

    // Add transitive dependents in one O(V + E) multi-source BFS.
    let mut visited = vec![false; graph.members.len()];
    let mut queue: VecDeque<usize> = VecDeque::with_capacity(directly_changed.source_changed.len());
    for &idx in &directly_changed.source_changed {
        if !visited[idx] {
            visited[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(node) = queue.pop_front() {
        for &dep in &graph.reverse_edges[node] {
            if !visited[dep] {
                visited[dep] = true;
                all_affected.insert(dep);
                queue.push_back(dep);
            }
        }
    }

    Ok(all_affected)
}

fn filter_ignored_changed_files(
    changed_files: Vec<PathBuf>,
    ignore_patterns: &[String],
) -> Result<Vec<PathBuf>, String> {
    if changed_files.is_empty() || ignore_patterns.is_empty() {
        return Ok(changed_files);
    }

    let matcher = compile_changed_files_ignore_patterns(ignore_patterns)?;
    Ok(changed_files
        .into_iter()
        .filter(|file| !matcher.is_match(file))
        .collect())
}

fn compile_changed_files_ignore_patterns(patterns: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .map_err(|e| format!("invalid changed files ignore pattern {pattern:?}: {e}"))?;
        builder.add(glob);
    }

    builder
        .build()
        .map_err(|e| format!("invalid changed files ignore patterns: {e}"))
}

fn compile_changed_files_test_patterns(patterns: &[String]) -> Result<Option<GlobSet>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }

    let mut builder = GlobSetBuilder::new();
    let mut added = 0usize;
    for pattern in patterns {
        if pattern.is_empty() {
            continue;
        }
        let glob =
            Glob::new(pattern).map_err(|e| format!("invalid test pattern {pattern:?}: {e}"))?;
        builder.add(glob);
        added += 1;
    }

    if added == 0 {
        return Ok(None);
    }

    builder
        .build()
        .map(Some)
        .map_err(|e| format!("invalid test patterns: {e}"))
}

fn classify_changed_file(file: &Path, test_matcher: Option<&GlobSet>) -> ChangeType {
    match test_matcher {
        Some(matcher) if matcher.is_match(file) => ChangeType::Test,
        _ => ChangeType::Source,
    }
}

fn record_change(sets: &mut AffectedSets, idx: usize, change_type: ChangeType) {
    match change_type {
        ChangeType::Source => {
            sets.test_only_changed.remove(&idx);
            sets.source_changed.insert(idx);
        }
        ChangeType::Test => {
            if !sets.source_changed.contains(&idx) {
                sets.test_only_changed.insert(idx);
            }
        }
    }
}

fn record_root_change(root_change_type: &mut Option<ChangeType>, change_type: ChangeType) {
    if *root_change_type != Some(ChangeType::Source) {
        *root_change_type = Some(change_type);
    }
}

/// Get changed files from git diff relative to the merge base of `HEAD` and
/// `base_ref`, including uncommitted working-tree edits while ignoring commits
/// that only landed on `base_ref`. Commit ranges containing `..` (such as
/// `HEAD~1..HEAD` or `main...HEAD`) are passed directly to `git diff`.
fn git_diff_files(repo_dir: &Path, base_ref: &str) -> Result<Vec<PathBuf>, AffectedError> {
    git_diff_files_with_program(repo_dir, base_ref, std::ffi::OsStr::new("git"))
}

fn git_diff_files_with_program(
    repo_dir: &Path,
    base_ref: &str,
    git_program: &std::ffi::OsStr,
) -> Result<Vec<PathBuf>, AffectedError> {
    if base_ref.is_empty() {
        return Err(AffectedError::Other("base ref must not be empty".into()));
    }
    // Reject refs that look like flags — branch names don't start with "-".
    // This prevents flag injection without relying on `--` positioning.
    if base_ref.starts_with('-') {
        return Err(AffectedError::Other(format!(
            "invalid base ref: '{}' (looks like a flag, not a branch name)",
            lpm_common::sanitize_terminal_inline(base_ref)
        )));
    }

    // Commit ranges (e.g. `HEAD~1..HEAD`, `main...HEAD`) already encode their
    // own endpoints and are passed directly to `git diff`.
    if base_ref.contains("..") {
        return git_diff_against_ref(repo_dir, git_program, base_ref, base_ref);
    }

    // Fast path (single git process): `git diff --merge-base <base_ref>^{commit}`
    // peels annotated tags to their commit on Git 2.39+ and compares the working
    // tree against the merge base of `<base_ref>` and `HEAD`, so commits that
    // only happened on `<base_ref>` are excluded while uncommitted edits stay visible.
    // Skip `^{commit}` for `:/<text>` search specs, where Git treats `^{commit}`
    // as literal search text rather than a peel suffix.
    let peeled = if base_ref.ends_with("^{commit}") || base_ref.starts_with(":/") {
        base_ref.to_string()
    } else {
        format!("{base_ref}^{{commit}}")
    };
    let mb_diff = git_command_with(repo_dir, git_program)
        .args([
            "diff",
            "--merge-base",
            "--name-only",
            "--no-renames",
            "-z",
            "--relative",
            &peeled,
            "--",
            ".",
        ])
        .output()
        .map_err(|e| AffectedError::Other(format!("failed to run git diff: {e}")))?;

    if mb_diff.status.success() {
        return parse_git_z_paths(&mb_diff.stdout).map_err(AffectedError::Other);
    }

    let diff_stderr = String::from_utf8_lossy(&mb_diff.stderr);
    let trimmed = diff_stderr.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("no merge base") {
        return fallback_to_tip_diff_with_warning(repo_dir, git_program, base_ref);
    }

    // Two-step fallback for criss-cross merges (choosing a single merge base
    // yields a safe superset of affected files), Git < 2.30 (which exits 129
    // with usage text rather than recognizing `--merge-base`), and older Git
    // versions that reject non-commit refs with `--merge-base`.
    let needs_two_step = mb_diff.status.code() == Some(129)
        || lower.starts_with("usage: git diff")
        || lower.contains("--merge-base only works with commits")
        || lower.contains("multiple merge bases")
        || lower.contains("unrecognized argument")
        || lower.contains("invalid option")
        || lower.contains("unknown option")
        || lower.contains("unrecognized option");
    if needs_two_step {
        return git_changed_files_two_step_merge_base(repo_dir, git_program, base_ref);
    }

    let display_stderr = if peeled != base_ref {
        trimmed.replace(&peeled, base_ref)
    } else {
        trimmed.to_string()
    };
    Err(classify_git_diff_failure(base_ref, &display_stderr))
}

fn git_changed_files_two_step_merge_base(
    repo_dir: &Path,
    git_program: &std::ffi::OsStr,
    base_ref: &str,
) -> Result<Vec<PathBuf>, AffectedError> {
    let mb_output = git_command_with(repo_dir, git_program)
        .args(["merge-base", "HEAD", base_ref])
        .output()
        .map_err(|e| AffectedError::Other(format!("failed to run git merge-base: {e}")))?;

    if mb_output.status.success() {
        let merge_base = String::from_utf8_lossy(&mb_output.stdout)
            .trim()
            .to_string();
        if !merge_base.is_empty() {
            return git_diff_against_ref(repo_dir, git_program, &merge_base, base_ref);
        }
    }

    let mb_stderr = String::from_utf8_lossy(&mb_output.stderr);
    let trimmed = mb_stderr.trim();
    if mb_output.status.code() == Some(1) && trimmed.is_empty() {
        if git_ref_exists(repo_dir, git_program, base_ref)? {
            return fallback_to_tip_diff_with_warning(repo_dir, git_program, base_ref);
        }
        return Err(AffectedError::BaseRefNotFound {
            base_ref: base_ref.to_string(),
            detail: format!("fatal: bad revision '{base_ref}'"),
        });
    }

    if trimmed
        .to_ascii_lowercase()
        .contains("not a git repository")
    {
        return Err(classify_git_diff_failure(base_ref, trimmed));
    }

    if !git_ref_exists(repo_dir, git_program, base_ref)? {
        return Err(AffectedError::BaseRefNotFound {
            base_ref: base_ref.to_string(),
            detail: first_non_empty_line(trimmed),
        });
    }

    Err(classify_git_diff_failure(base_ref, trimmed))
}

fn git_ref_exists(
    repo_dir: &Path,
    git_program: &std::ffi::OsStr,
    git_ref: &str,
) -> Result<bool, AffectedError> {
    let peel = if git_ref.ends_with("^{commit}") || git_ref.starts_with(":/") {
        git_ref.to_string()
    } else {
        format!("{git_ref}^{{commit}}")
    };
    let out = git_command_with(repo_dir, git_program)
        .args(["rev-parse", "--verify", "--quiet", &peel])
        .output()
        .map_err(|e| AffectedError::Other(format!("failed to run git rev-parse: {e}")))?;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let trimmed = stderr.trim();
    if out.status.code() == Some(1) && trimmed.is_empty() {
        return Ok(false);
    }
    Err(AffectedError::Other(format!(
        "git rev-parse failed: {}",
        first_non_empty_line(trimmed)
    )))
}

fn fallback_to_tip_diff_with_warning(
    repo_dir: &Path,
    git_program: &std::ffi::OsStr,
    base_ref: &str,
) -> Result<Vec<PathBuf>, AffectedError> {
    let safe_ref = lpm_common::sanitize_terminal_inline(base_ref);
    eprintln!(
        "warning: no merge base found between HEAD and '{safe_ref}' (shallow clone or unrelated history); falling back to comparing against '{safe_ref}' directly"
    );
    git_diff_against_ref(repo_dir, git_program, base_ref, base_ref)
}

fn git_diff_against_ref(
    repo_dir: &Path,
    git_program: &std::ffi::OsStr,
    diff_ref: &str,
    requested_base_ref: &str,
) -> Result<Vec<PathBuf>, AffectedError> {
    let output = git_command_with(repo_dir, git_program)
        // diff_ref in revision position (before `--`), `--` separates from pathspecs.
        .args([
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            "--relative",
            diff_ref,
            "--",
            ".",
        ])
        .output()
        .map_err(|e| AffectedError::Other(format!("failed to run git diff: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(classify_git_diff_failure(requested_base_ref, stderr.trim()));
    }

    parse_git_z_paths(&output.stdout).map_err(AffectedError::Other)
}

fn parse_git_z_paths(stdout: &[u8]) -> Result<Vec<PathBuf>, String> {
    stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(git_path)
        .collect()
}

fn first_non_empty_line(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("unknown git error")
        .to_string()
}

fn classify_git_diff_failure(base_ref: &str, stderr: &str) -> AffectedError {
    let lower = stderr.to_ascii_lowercase();
    let detail = first_non_empty_line(stderr);

    if lower.contains("bad revision")
        || lower.contains("unknown revision")
        || lower.contains("not a valid object name")
        || lower.contains("needed a single revision")
    {
        return AffectedError::BaseRefNotFound {
            base_ref: base_ref.to_string(),
            detail,
        };
    }

    AffectedError::Other(format!("git diff failed: {detail}"))
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "shares the fallible non-Unix decoding contract"
)]
fn git_path(bytes: &[u8]) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt as _;
    Ok(Path::new(std::ffi::OsStr::from_bytes(bytes)).to_path_buf())
}

#[cfg(not(unix))]
fn git_path(bytes: &[u8]) -> Result<PathBuf, String> {
    std::str::from_utf8(bytes)
        .map(PathBuf::from)
        .map_err(|_| "Git worktree path is not valid UTF-8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{DependencyEdge, DependencyKind, GraphNode, WorkspaceGraph};
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn make_graph(members: &[(&str, &str)], edges: Vec<Vec<usize>>) -> WorkspaceGraph {
        let nodes: Vec<GraphNode> = members
            .iter()
            .map(|(name, path)| GraphNode {
                name: name.to_string(),
                path: PathBuf::from(path),
            })
            .collect();

        let n = nodes.len();
        let mut reverse_edges = vec![vec![]; n];
        let mut dependency_edges = vec![vec![]; n];
        let mut reverse_dependency_edges = vec![vec![]; n];
        for (i, deps) in edges.iter().enumerate() {
            for &dep in deps {
                reverse_edges[dep].push(i);
                dependency_edges[i].push(DependencyEdge {
                    target: dep,
                    kind: DependencyKind::Dependency,
                });
                reverse_dependency_edges[dep].push(DependencyEdge {
                    target: i,
                    kind: DependencyKind::Dependency,
                });
            }
        }

        let mut name_to_idx = HashMap::new();
        for (idx, node) in nodes.iter().enumerate() {
            name_to_idx.insert(node.name.clone(), idx);
        }

        WorkspaceGraph {
            members: nodes,
            edges,
            reverse_edges,
            dependency_edges,
            reverse_dependency_edges,
            name_to_idx,
        }
    }

    #[test]
    fn prefix_collision_packages_api_vs_api_client() {
        // This is the critical bug test: "packages/api-client/src/main.ts"
        // should NOT match "packages/api"
        let graph = make_graph(
            &[
                ("api", "/workspace/packages/api"),
                ("api-client", "/workspace/packages/api-client"),
            ],
            vec![vec![], vec![]],
        );

        let workspace_root = Path::new("/workspace");

        // Simulate a change in api-client only
        let changed = vec!["packages/api-client/src/main.ts".to_string()];

        let mut directly_changed: HashSet<usize> = HashSet::new();
        for file in &changed {
            for (idx, member) in graph.members.iter().enumerate() {
                let member_rel = member
                    .path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&member.path)
                    .to_string_lossy();
                let member_with_sep = format!("{member_rel}/");
                if file.starts_with(&member_with_sep) || file == member_rel.as_ref() {
                    directly_changed.insert(idx);
                }
            }
        }

        // Should only match api-client (index 1), NOT api (index 0)
        assert!(
            !directly_changed.contains(&0),
            "packages/api should NOT match"
        );
        assert!(
            directly_changed.contains(&1),
            "packages/api-client should match"
        );
    }

    #[test]
    fn root_level_change_affects_all() {
        let graph = make_graph(
            &[
                ("utils", "/workspace/packages/utils"),
                ("app", "/workspace/packages/app"),
            ],
            vec![vec![], vec![0]],
        );

        let workspace_root = Path::new("/workspace");
        let member_paths: Vec<String> = graph
            .members
            .iter()
            .map(|m| {
                m.path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&m.path)
                    .to_string_lossy()
                    .to_string()
            })
            .collect();

        // package.json at root doesn't match any member
        let file = "package.json";
        let matched = member_paths.iter().any(|rel| {
            let with_sep = format!("{rel}/");
            file.starts_with(&with_sep) || file == rel.as_str()
        });

        assert!(!matched, "root package.json should NOT match any member");
        // This means has_root_change = true → all packages affected
    }

    #[test]
    fn exact_member_path_matches() {
        // Edge case: changed file IS the member path (unlikely but valid)
        let member_rel = "packages/utils";
        let file = "packages/utils";
        let member_with_sep = format!("{member_rel}/");
        assert!(
            file.starts_with(&member_with_sep) || file == member_rel,
            "exact path match should work"
        );
    }

    #[test]
    fn git_diff_outside_repository_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(git_diff_files(dir.path(), "nonexistent-branch").is_err());
    }

    // -- git flag injection --

    #[test]
    fn git_diff_rejects_empty_base_ref() {
        let dir = tempfile::tempdir().unwrap();
        let result = git_diff_files(dir.path(), "");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must not be empty"),
            "should reject empty base ref"
        );
    }

    #[test]
    fn git_diff_rejects_flag_like_ref() {
        let dir = tempfile::tempdir().unwrap();
        let result = git_diff_files(dir.path(), "--output=foo");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("looks like a flag"),
            "should explicitly reject flag-like ref, got: {err}"
        );
    }

    #[test]
    fn git_diff_rejects_single_dash_ref() {
        let dir = tempfile::tempdir().unwrap();
        let result = git_diff_files(dir.path(), "-n");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("looks like a flag")
        );
    }

    // -- Integration test: real git repo --

    /// Helper to run a git command in a directory.
    fn git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn git_diff_files_detects_changes_in_real_repo() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Set up a git repo with a file on main
        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "init"]);

        // Create a feature branch and make a change
        git(root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/utils/src/index.js"), "v2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change utils"]);

        // Verify git_diff_files finds the changed file
        let files = git_diff_files(root, "main").unwrap();
        assert!(
            !files.is_empty(),
            "git_diff_files should detect changes between feature and main"
        );
        assert!(
            files.contains(&PathBuf::from("packages/utils/src/index.js")),
            "should contain the changed file, got: {files:?}"
        );
    }

    #[test]
    fn find_affected_detects_changed_package_in_real_repo() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Set up workspace: utils (no deps), app (depends on utils)
        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/app/src/index.js"), "v1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "init"]);

        // Feature branch: change only utils
        git(root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/utils/src/index.js"), "v2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change utils"]);

        // Build graph: app depends on utils
        let graph = make_graph(
            &[
                ("utils", &root.join("packages/utils").to_string_lossy()),
                ("app", &root.join("packages/app").to_string_lossy()),
            ],
            vec![vec![], vec![0]], // app depends on utils
        );

        let affected = find_affected(&graph, root, "main").unwrap();
        assert!(
            affected.contains(&0),
            "utils (index 0) should be directly affected"
        );
        assert!(
            affected.contains(&1),
            "app (index 1) should be transitively affected (depends on utils)"
        );
    }

    // -- root change short-circuit --

    #[test]
    fn root_change_returns_all_members_directly() {
        let graph = make_graph(
            &[
                ("a", "/workspace/packages/a"),
                ("b", "/workspace/packages/b"),
                ("c", "/workspace/packages/c"),
            ],
            // c depends on b depends on a
            vec![vec![], vec![0], vec![1]],
        );

        // Simulate: find_affected logic with has_root_change = true
        // Should return all indices without computing transitive_dependents
        let has_root_change = true;
        if has_root_change {
            let result: HashSet<usize> = (0..graph.members.len()).collect();
            assert_eq!(result.len(), 3);
            assert!(result.contains(&0));
            assert!(result.contains(&1));
            assert!(result.contains(&2));
        }
    }

    // ── find_affected_direct_only ─────────────────────────────────────────

    /// Set up a real git repo with a workspace and a feature branch.
    /// Returns the temp dir handle (must outlive the assertions to keep
    /// the temp directory alive) and the workspace graph rooted in it.
    fn setup_two_package_workspace_with_change(
        change_in: &str,
    ) -> (tempfile::TempDir, WorkspaceGraph, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/app/src/index.js"), "v1").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        // Feature branch with the targeted change
        git(&root, &["checkout", "-b", "feature"]);
        std::fs::write(
            root.join(format!("packages/{change_in}/src/index.js")),
            "v2",
        )
        .unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "change"]);

        // Build graph: app depends on utils
        let graph = make_graph(
            &[
                ("utils", &root.join("packages/utils").to_string_lossy()),
                ("app", &root.join("packages/app").to_string_lossy()),
            ],
            vec![vec![], vec![0]], // app depends on utils
        );

        (dir, graph, root)
    }

    fn setup_two_package_workspace_with_changed_file(
        changed_file: &str,
    ) -> (tempfile::TempDir, WorkspaceGraph, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/utils/src/index.test.js"), "v1").unwrap();
        std::fs::write(root.join("packages/app/src/index.js"), "v1").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        git(&root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join(changed_file), "v2").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "change"]);

        let graph = make_graph(
            &[
                ("utils", &root.join("packages/utils").to_string_lossy()),
                ("app", &root.join("packages/app").to_string_lossy()),
            ],
            vec![vec![], vec![0]],
        );

        (dir, graph, root)
    }

    #[test]
    fn find_affected_direct_only_excludes_transitive_dependents() {
        // utils changes, app depends on utils.
        // direct-only must return ONLY {utils}, not {utils, app}.
        let (_dir, graph, root) = setup_two_package_workspace_with_change("utils");

        let direct = find_affected_direct_only(&graph, &root, "main").unwrap();

        assert!(direct.contains(&0), "utils is directly changed");
        assert!(
            !direct.contains(&1),
            "app must NOT be in direct-only result (it's a dependent, not a direct change)"
        );
        assert_eq!(direct.len(), 1);
    }

    #[test]
    fn find_affected_direct_only_returns_directly_changed_leaf() {
        // app changes but nothing depends on app.
        // Both direct-only AND find_affected return only {app}.
        let (_dir, graph, root) = setup_two_package_workspace_with_change("app");

        let direct = find_affected_direct_only(&graph, &root, "main").unwrap();
        assert!(direct.contains(&1), "app is directly changed");
        assert!(!direct.contains(&0));
        assert_eq!(direct.len(), 1);
    }

    #[test]
    fn find_affected_direct_only_short_circuits_on_root_change() {
        // A root-level change (e.g., package.json at workspace root) is treated
        // as touching all members directly. This semantic is shared with
        // find_affected — both functions return all members on root change.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/app/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        // Change a root-level file ONLY
        git(&root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("package.json"), r#"{"updated": true}"#).unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "root change"]);

        let graph = make_graph(
            &[
                ("utils", &root.join("packages/utils").to_string_lossy()),
                ("app", &root.join("packages/app").to_string_lossy()),
            ],
            vec![vec![], vec![0]],
        );

        let direct = find_affected_direct_only(&graph, &root, "main").unwrap();
        assert_eq!(
            direct.len(),
            2,
            "root-level change must short-circuit to all members in direct-only too"
        );
        assert!(direct.contains(&0));
        assert!(direct.contains(&1));
    }

    #[test]
    fn find_affected_direct_only_returns_empty_for_no_changes() {
        // Same branch, no changes between HEAD and main.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::write(root.join("packages/utils/src/index.js"), "v1").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        let graph = make_graph(
            &[("utils", &root.join("packages/utils").to_string_lossy())],
            vec![vec![]],
        );

        // Comparing main to itself should yield no changes
        let direct = find_affected_direct_only(&graph, &root, "main").unwrap();
        assert!(direct.is_empty());
    }

    #[test]
    fn find_affected_legacy_still_includes_transitive_dependents() {
        // CRITICAL D1 REGRESSION: the legacy find_affected behavior — including
        // transitive dependents — must NOT change. The filter engine will use
        // find_affected_direct_only; the existing `--affected` CLI flag and any
        // other consumer of find_affected must keep getting dependents.
        let (_dir, graph, root) = setup_two_package_workspace_with_change("utils");

        let with_dependents = find_affected(&graph, &root, "main").unwrap();

        assert!(
            with_dependents.contains(&0),
            "utils (directly changed) is in the result"
        );
        assert!(
            with_dependents.contains(&1),
            "app (transitive dependent of utils) MUST be in the legacy result"
        );
        assert_eq!(with_dependents.len(), 2);
    }

    #[test]
    fn find_affected_is_superset_of_find_affected_direct_only() {
        // Formal property: for every (graph, ref) pair, find_affected returns
        // a superset of find_affected_direct_only. The difference is exactly
        // the transitive dependents.
        let (_dir, graph, root) = setup_two_package_workspace_with_change("utils");

        let direct = find_affected_direct_only(&graph, &root, "main").unwrap();
        let with_deps = find_affected(&graph, &root, "main").unwrap();

        for &idx in &direct {
            assert!(
                with_deps.contains(&idx),
                "find_affected must contain every member from find_affected_direct_only"
            );
        }
        assert!(with_deps.len() >= direct.len());
    }

    #[test]
    fn changed_files_ignore_pattern_removes_matching_direct_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils")).unwrap();
        std::fs::write(root.join("packages/utils/package.json"), "{}").unwrap();
        std::fs::write(root.join("packages/utils/README.md"), "before").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        git(&root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/utils/README.md"), "after").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "readme change"]);

        let graph = make_graph(
            &[("utils", &root.join("packages/utils").to_string_lossy())],
            vec![vec![]],
        );
        let patterns = vec!["**/README.md".to_string()];

        let direct = find_affected_direct_only_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                changed_files_ignore_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();

        assert!(
            direct.is_empty(),
            "README-only changes matching the ignore pattern should not mark the package changed"
        );
    }

    #[test]
    fn changed_files_ignore_pattern_runs_before_dependent_expansion() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        git(&root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/utils")).unwrap();
        std::fs::create_dir_all(root.join("packages/app")).unwrap();
        std::fs::write(root.join("packages/utils/package.json"), "{}").unwrap();
        std::fs::write(root.join("packages/app/package.json"), "{}").unwrap();
        std::fs::write(root.join("packages/utils/README.md"), "before").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        git(&root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/utils/README.md"), "after").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "readme change"]);

        let graph = make_graph(
            &[
                ("utils", &root.join("packages/utils").to_string_lossy()),
                ("app", &root.join("packages/app").to_string_lossy()),
            ],
            vec![vec![], vec![0]],
        );
        let patterns = vec!["**/README.md".to_string()];

        let affected = find_affected_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                changed_files_ignore_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();

        assert!(
            affected.is_empty(),
            "ignored direct changes should not expand to dependent packages"
        );
    }

    #[test]
    fn invalid_changed_files_ignore_pattern_returns_error() {
        let (_dir, graph, root) = setup_two_package_workspace_with_change("utils");
        let patterns = vec!["[".to_string()];

        let err = find_affected_direct_only_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                changed_files_ignore_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("invalid changed files ignore pattern"),
            "error should identify the invalid ignore glob: {err}"
        );
    }

    #[test]
    fn test_pattern_partitions_test_only_changes_without_dependent_expansion() {
        let (_dir, graph, root) =
            setup_two_package_workspace_with_changed_file("packages/utils/src/index.test.js");
        let patterns = vec!["**/*.test.js".to_string()];

        let direct = find_affected_direct_sets_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                test_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();
        let affected = find_affected_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                test_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();

        assert!(direct.source_changed.is_empty());
        assert_eq!(direct.test_only_changed, HashSet::from([0usize]));
        assert_eq!(affected, HashSet::from([0usize]));
    }

    #[test]
    fn test_pattern_keeps_source_changes_as_dependent_expansion_seeds() {
        let (_dir, graph, root) =
            setup_two_package_workspace_with_changed_file("packages/utils/src/index.js");
        let patterns = vec!["**/*.test.js".to_string()];

        let direct = find_affected_direct_sets_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                test_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();
        let affected = find_affected_with_options(
            &graph,
            &root,
            "main",
            AffectedOptions {
                test_patterns: &patterns,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(direct.source_changed, HashSet::from([0usize]));
        assert!(direct.test_only_changed.is_empty());
        assert_eq!(affected, HashSet::from([0usize, 1]));
    }

    #[test]
    fn find_affected_matches_nested_members_without_sibling_prefix_collision() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/api/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/api/sub/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/api-client/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/web/src")).unwrap();
        std::fs::write(root.join("packages/api/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/api/sub/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/api-client/src/index.js"), "v1").unwrap();
        std::fs::write(root.join("packages/web/src/index.js"), "v1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "init"]);

        git(root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/api/sub/src/index.js"), "v2").unwrap();
        std::fs::write(root.join("packages/api-client/src/index.js"), "v2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change nested and sibling"]);

        // 0 = api, 1 = api-sub (nested inside api), 2 = api-client (sibling prefix), 3 = web (depends on api-client)
        let graph = make_graph(
            &[
                ("api", &root.join("packages/api").to_string_lossy()),
                ("api-sub", &root.join("packages/api/sub").to_string_lossy()),
                (
                    "api-client",
                    &root.join("packages/api-client").to_string_lossy(),
                ),
                ("web", &root.join("packages/web").to_string_lossy()),
            ],
            vec![vec![], vec![], vec![], vec![2]],
        );

        let direct = find_affected_direct_only(&graph, root, "main").unwrap();
        assert_eq!(
            direct,
            HashSet::from([0usize, 1, 2]),
            "nested member file should match both outer and nested members, plus sibling api-client"
        );
        let affected = find_affected(&graph, root, "main").unwrap();
        assert_eq!(
            affected,
            HashSet::from([0usize, 1, 2, 3]),
            "transitive dependent web of api-client should be included"
        );
    }

    #[test]
    fn affected_ignores_packages_changed_only_on_the_base_branch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a1").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "initial"]);

        git(root, &["checkout", "-b", "feature"]);
        std::fs::write(root.join("packages/a/index.js"), "a2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change a on feature"]);

        git(root, &["checkout", "main"]);
        std::fs::write(root.join("packages/b/index.js"), "b2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change b on main"]);

        git(root, &["checkout", "feature"]);

        let graph = make_graph(
            &[
                ("a", &root.join("packages/a").to_string_lossy()),
                ("b", &root.join("packages/b").to_string_lossy()),
            ],
            vec![vec![], vec![]],
        );

        let affected = find_affected(&graph, root, "main").unwrap();
        assert_eq!(
            affected,
            HashSet::from([0usize]),
            "only package a changed on feature; package b changed only on main"
        );
    }

    #[test]
    fn affected_still_sees_uncommitted_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a1").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "initial"]);

        git(root, &["checkout", "-b", "feature"]);
        git(root, &["checkout", "main"]);
        std::fs::write(root.join("packages/b/index.js"), "b2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "change b on main"]);
        git(root, &["checkout", "feature"]);

        // Make an uncommitted tracked edit in package a.
        std::fs::write(root.join("packages/a/index.js"), "a-dirty").unwrap();

        let graph = make_graph(
            &[
                ("a", &root.join("packages/a").to_string_lossy()),
                ("b", &root.join("packages/b").to_string_lossy()),
            ],
            vec![vec![], vec![]],
        );

        let affected = find_affected(&graph, root, "main").unwrap();
        assert_eq!(
            affected,
            HashSet::from([0usize]),
            "uncommitted edit in package a must still be detected while base-only b is ignored"
        );
    }

    #[test]
    fn affected_falls_back_to_tip_diff_when_no_merge_base_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "v1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "main commit"]);

        // Create an orphan branch with no common ancestor to simulate a shallow clone
        // with no merge base.
        git(root, &["checkout", "--orphan", "shallow-feature"]);
        std::fs::write(root.join("packages/a/index.js"), "v2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "orphan commit"]);

        let graph = make_graph(
            &[("a", &root.join("packages/a").to_string_lossy())],
            vec![vec![]],
        );
        let affected = find_affected(&graph, root, "main").unwrap();
        assert_eq!(affected, HashSet::from([0usize]));
    }

    #[test]
    fn affected_classifies_missing_base_ref_as_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "master"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "v1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "init"]);

        let graph = make_graph(
            &[("a", &root.join("packages/a").to_string_lossy())],
            vec![vec![]],
        );
        let err = find_affected(&graph, root, "main").unwrap_err();
        assert!(
            matches!(err, AffectedError::BaseRefNotFound { ref base_ref, .. } if base_ref == "main"),
            "expected BaseRefNotFound for missing 'main' ref, got: {err:?}"
        );
    }

    #[test]
    fn affected_supports_explicit_commit_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a1").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "c1"]);

        std::fs::write(root.join("packages/a/index.js"), "a2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "c2"]);

        let graph = make_graph(
            &[
                ("a", &root.join("packages/a").to_string_lossy()),
                ("b", &root.join("packages/b").to_string_lossy()),
            ],
            vec![vec![], vec![]],
        );

        let affected = find_affected(&graph, root, "HEAD~1..HEAD").unwrap();
        assert_eq!(affected, HashSet::from([0usize]));
    }

    #[test]
    fn affected_handles_criss_cross_merges_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a0").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b0").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "base"]);

        // Create two branches A (main) and B (feat), each with a commit.
        git(root, &["checkout", "-b", "feat"]);
        std::fs::write(root.join("packages/a/feat1.js"), "f1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "feat1"]);

        git(root, &["checkout", "main"]);
        std::fs::write(root.join("packages/b/main1.js"), "m1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "main1"]);

        // Criss-cross merge: branch main2 merges feat1, while feat merges main1.
        git(root, &["checkout", "-b", "main-cross", "main"]);
        git(
            root,
            &[
                "merge",
                "--no-ff",
                "feat",
                "-m",
                "merge feat into main-cross",
            ],
        );

        git(root, &["checkout", "feat"]);
        git(
            root,
            &["merge", "--no-ff", "main", "-m", "merge main into feat"],
        );

        // Point main at main-cross and make one more commit in package a on feat.
        git(root, &["branch", "-f", "main", "main-cross"]);
        std::fs::write(root.join("packages/a/feat2.js"), "f2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "feat2"]);

        let graph = make_graph(
            &[
                ("a", &root.join("packages/a").to_string_lossy()),
                ("b", &root.join("packages/b").to_string_lossy()),
            ],
            vec![vec![], vec![]],
        );

        let affected = find_affected(&graph, root, "main")
            .expect("criss-cross merge must not fail affected detection");
        assert!(
            affected.contains(&0),
            "package a changed on feat: {affected:?}"
        );
    }

    #[test]
    fn affected_does_not_misclassify_dubious_ownership_as_missing_base_ref() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a0").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "base"]);

        // Simulate git's dubious-ownership error message directly through
        // classification AND verify `git_ref_exists` propagates exit-128 errors
        // (such as non-repo / dubious ownership) as `AffectedError::Other`.
        let classified = classify_git_diff_failure(
            "main",
            "fatal: detected dubious ownership in repository at '/tmp/repo'\nTo add an exception for this directory, call:\n\tgit config --global --add safe.directory /tmp/repo",
        );
        assert!(
            matches!(classified, AffectedError::Other(ref msg) if msg.contains("dubious ownership")),
            "dubious ownership must not be misclassified as BaseRefNotFound: {classified:?}"
        );

        let non_repo = tempfile::tempdir().unwrap();
        let err = git_ref_exists(non_repo.path(), std::ffi::OsStr::new("git"), "main")
            .expect_err("exit-128 git rev-parse error must propagate as AffectedError::Other");
        assert!(
            matches!(err, AffectedError::Other(ref msg) if msg.contains("git rev-parse failed")),
            "expected AffectedError::Other, got: {err:?}"
        );
    }

    #[test]
    fn affected_supports_annotated_tags_on_fast_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        git(root, &["init", "-b", "main"]);
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(root.join("packages/a/index.js"), "a1").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b1").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "v1"]);
        git(root, &["tag", "-a", "v1.0.0", "-m", "release v1.0.0"]);

        std::fs::write(root.join("packages/a/index.js"), "a2").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "a2"]);

        let graph = make_graph(
            &[
                ("a", &root.join("packages/a").to_string_lossy()),
                ("b", &root.join("packages/b").to_string_lossy()),
            ],
            vec![vec![], vec![]],
        );

        let affected = find_affected(&graph, root, "v1.0.0")
            .expect("annotated tag base ref must resolve cleanly");
        assert_eq!(affected, HashSet::from([0usize]));

        // Commit-message search refs (`:/<text>`) must work without `^{commit}` mangling.
        let affected_search = find_affected(&graph, root, ":/v1")
            .expect("commit message search base ref `:/v1` must resolve cleanly");
        assert_eq!(affected_search, HashSet::from([0usize]));
    }

    #[cfg(unix)]
    #[test]
    fn affected_falls_back_to_two_step_merge_base_on_old_git_usage_and_commit_only_errors() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        // Write to a sibling temporary file, close the descriptor, chmod +x,
        // and atomically rename into place to avoid ETXTBSY races in parallel runs.
        fn write_executable_shim(dir: &Path, name: &str, body: &str) -> PathBuf {
            let tmp_path = dir.join(format!(".{name}.tmp"));
            let final_path = dir.join(name);
            {
                let mut f = std::fs::File::create(&tmp_path).unwrap();
                f.write_all(body.as_bytes()).unwrap();
                f.sync_all().unwrap();
            }
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&tmp_path, &final_path).unwrap();
            final_path
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();

        git(&root, &["init", "-b", "main"]);
        std::fs::write(root.join("packages/a/index.js"), "a1").unwrap();
        std::fs::write(root.join("packages/b/index.js"), "b1").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        git(&root, &["checkout", "-b", "feat"]);
        std::fs::write(root.join("packages/a/index.js"), "a2").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "feat change"]);

        // Advance main on package b; merge-base diff must still report only package a.
        git(&root, &["checkout", "main"]);
        std::fs::write(root.join("packages/b/index.js"), "b2").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "main change"]);
        git(&root, &["checkout", "feat"]);

        // Shim 1: Git < 2.30 exits 129 with `usage: git diff` on `--merge-base`.
        let shim_old_git = write_executable_shim(
            dir.path(),
            "git-old",
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--merge-base\" ]; then\n    echo 'usage: git diff [<options>] [<commit>] [--] [<path>...]' >&2\n    exit 129\n  fi\ndone\nexec git \"$@\"\n",
        );

        let files_old = git_diff_files_with_program(&root, "main", shim_old_git.as_os_str())
            .expect("exit-129 usage error must fall back to two-step merge-base");
        assert_eq!(files_old, vec![PathBuf::from("packages/a/index.js")]);

        // Shim 2: Git 2.39 returns `fatal: --merge-base only works with commits`.
        let shim_commit_only = write_executable_shim(
            dir.path(),
            "git-commit-only",
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--merge-base\" ]; then\n    echo 'fatal: --merge-base only works with commits' >&2\n    exit 128\n  fi\ndone\nexec git \"$@\"\n",
        );

        let files_commit_only =
            git_diff_files_with_program(&root, "main", shim_commit_only.as_os_str())
                .expect("commit-only --merge-base error must fall back to two-step merge-base");
        assert_eq!(
            files_commit_only,
            vec![PathBuf::from("packages/a/index.js")]
        );
    }
}
