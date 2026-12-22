//! Sticky per-worktree workspace focus (`.lpm/focus.json` + `LPM_FOCUS`).
//!
//! Focus narrows which workspace members are installed in a worktree while
//! keeping root `.` always active and keeping global operations (`lpm.lock`
//! resolution, `lpm ci`, `lpm deploy`, `lpm publish`, `lpm workspace check`)
//! operating on the complete workspace. Commands whose targets or `--affected`
//! dependent closure reach outside focus fail loudly before running anything
//! with `focus_excludes_target`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use lpm_common::LpmError;
use lpm_task::filter::{FilterEngine, FilterExpr};
use lpm_task::graph::WorkspaceGraph;
use lpm_workspace::Workspace;

pub const FOCUS_ENV_VAR: &str = "LPM_FOCUS";
pub const FOCUS_FILE_REL_PATH: &str = ".lpm/focus.json";
pub const FOCUS_EXCLUDES_TARGET_CODE: &str = "focus_excludes_target";
const FOCUS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusSource {
    Env,
    File,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusFile {
    pub version: u32,
    pub filters: Vec<String>,
}

/// Stable JSON summary of active worktree focus included in workspace `--json`
/// envelopes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WorkspaceFocusEnvelope {
    pub active: bool,
    pub source: FocusSource,
    pub filters: Vec<String>,
    pub member_count: usize,
    pub workspace_member_count: usize,
    pub unchecked_dependents: Vec<String>,
}

/// Resolved focus state for a workspace checkout.
#[derive(Debug, Clone)]
pub struct ResolvedWorkspaceFocus {
    pub active: bool,
    pub source: FocusSource,
    pub filters: Vec<String>,
    /// Focused workspace member indices (matched members plus their transitive
    /// internal workspace dependencies). When `active == false`, contains all
    /// workspace members `0..workspace_member_count`.
    pub member_indices: HashSet<usize>,
    pub workspace_member_count: usize,
    /// Sorted names of unfocused workspace members that transitively depend on
    /// at least one focused member.
    pub unchecked_dependents: Vec<String>,
}

impl ResolvedWorkspaceFocus {
    pub fn to_envelope(&self) -> WorkspaceFocusEnvelope {
        WorkspaceFocusEnvelope {
            active: self.active,
            source: self.source,
            filters: self.filters.clone(),
            member_count: self.member_indices.len(),
            workspace_member_count: self.workspace_member_count,
            unchecked_dependents: self.unchecked_dependents.clone(),
        }
    }

    pub fn focused_member_names(&self, graph: &WorkspaceGraph) -> Vec<String> {
        let mut names: Vec<String> = self
            .member_indices
            .iter()
            .filter_map(|&idx| graph.members.get(idx).map(|m| m.name.clone()))
            .collect();
        names.sort();
        names
    }
}

/// Details returned when a command's target set or `--affected` upward closure
/// reaches outside the active worktree focus.
#[derive(Debug, Clone)]
pub struct FocusExclusionError {
    pub excluded_members: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub expand_command: String,
    pub message: String,
    pub focus: WorkspaceFocusEnvelope,
}

impl FocusExclusionError {
    pub fn into_lpm_error(self) -> LpmError {
        LpmError::FocusExcludesTarget(self.message)
    }
}

impl From<Box<FocusExclusionError>> for LpmError {
    fn from(err: Box<FocusExclusionError>) -> Self {
        err.into_lpm_error()
    }
}

pub fn focus_file_path(workspace_root: &Path) -> PathBuf {
    workspace_root.join(".lpm").join("focus.json")
}

/// Normalize and validate raw focus filter strings.
///
/// Rejects empty expressions, invalid filter syntax, and git-ref filters
/// (`[...]`) since focus is sticky state rather than a git diff.
pub fn validate_focus_filters(raw_filters: &[String]) -> Result<Vec<String>, LpmError> {
    let mut normalized = Vec::with_capacity(raw_filters.len());
    let mut seen = HashSet::new();
    for raw in raw_filters {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::ValueValidation,
                message: "focus filter cannot be empty".to_string(),
            });
        }
        let parsed = crate::workspace_select::parse_filter_expr(trimmed).map_err(|reason| {
            LpmError::Usage {
                kind: lpm_common::UsageKind::ValueValidation,
                message: format!("invalid focus filter {trimmed:?}: {reason}"),
            }
        })?;
        if parsed.contains_git_ref() {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::ValueValidation,
                message: format!(
                    "focus filter {trimmed:?} cannot use a git-ref selector (`[...]`); \
                     use package names, globs, directory paths, or graph selectors like `...@scope/pkg`"
                ),
            });
        }
        if seen.insert(trimmed.to_string()) {
            normalized.push(trimmed.to_string());
        }
    }
    if normalized.is_empty() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ValueValidation,
            message: "at least one workspace filter is required to set focus".to_string(),
        });
    }
    Ok(normalized)
}

fn parse_env_filters(raw: &str) -> Vec<String> {
    raw.split(|ch: char| ch == ',' || ch.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Read `<workspace_root>/.lpm/focus.json` safely (bounded size, rejecting symlinks).
/// Returns `Ok(None)` when the file does not exist.
pub fn read_focus_file(workspace_root: &Path) -> Result<Option<FocusFile>, LpmError> {
    let path = focus_file_path(workspace_root);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(LpmError::Workspace(format!(
                "failed to inspect {}: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(LpmError::Workspace(format!(
            "{} must be a regular file (run `lpm workspace focus --clear` to reset)",
            path.display()
        )));
    }
    let raw = lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .map_err(|err| {
            LpmError::Workspace(format!(
                "failed to read {}: {err} (run `lpm workspace focus --clear` to reset)",
                path.display()
            ))
        })?;
    let parsed: FocusFile = serde_json::from_str(&raw).map_err(|err| {
        LpmError::Workspace(format!(
            "invalid {}: {err} (run `lpm workspace focus --clear` to reset)",
            path.display()
        ))
    })?;
    if parsed.version != FOCUS_SCHEMA_VERSION {
        return Err(LpmError::Workspace(format!(
            "unsupported {} version {} (expected {}); run `lpm workspace focus --clear` to reset",
            path.display(),
            parsed.version,
            FOCUS_SCHEMA_VERSION
        )));
    }
    let filters = validate_focus_filters(&parsed.filters).map_err(|err| {
        LpmError::Workspace(format!(
            "invalid filters in {}: {err} (run `lpm workspace focus --clear` to reset)",
            path.display()
        ))
    })?;
    Ok(Some(FocusFile {
        version: FOCUS_SCHEMA_VERSION,
        filters,
    }))
}

/// Read raw active focus filters and their source (`LPM_FOCUS` overrides `.lpm/focus.json`).
pub fn load_focus_spec(workspace_root: &Path) -> Result<(FocusSource, Vec<String>), LpmError> {
    if let Ok(raw_env) = std::env::var(FOCUS_ENV_VAR) {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            let parsed = parse_env_filters(trimmed);
            let validated = validate_focus_filters(&parsed).map_err(|err| {
                LpmError::Config(format!("invalid {FOCUS_ENV_VAR} value {trimmed:?}: {err}"))
            })?;
            return Ok((FocusSource::Env, validated));
        }
    }
    if let Some(file) = read_focus_file(workspace_root)? {
        return Ok((FocusSource::File, file.filters));
    }
    Ok((FocusSource::None, Vec::new()))
}

/// Evaluate focus filters against `graph`, expanding each matched member to
/// include its transitive internal workspace dependencies so focused installs
/// and local verification remain self-consistent.
pub fn resolve_focus_from_filters(
    workspace_root: &Path,
    graph: &WorkspaceGraph,
    source: FocusSource,
    filters: Vec<String>,
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let total = graph.len();
    if source == FocusSource::None || filters.is_empty() {
        return Ok(ResolvedWorkspaceFocus {
            active: false,
            source: FocusSource::None,
            filters: Vec::new(),
            member_indices: (0..total).collect(),
            workspace_member_count: total,
            unchecked_dependents: Vec::new(),
        });
    }

    let exprs: Vec<FilterExpr> = filters
        .iter()
        .map(|raw| {
            crate::workspace_select::parse_filter_expr(raw).map_err(|reason| LpmError::Usage {
                kind: lpm_common::UsageKind::ValueValidation,
                message: format!("invalid focus filter {raw:?}: {reason}"),
            })
        })
        .collect::<Result<_, _>>()?;
    if let Some(bad) = exprs
        .iter()
        .zip(&filters)
        .find(|(e, _)| e.contains_git_ref())
    {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ValueValidation,
            message: format!(
                "focus filter {:?} cannot use a git-ref selector (`[...]`)",
                bad.1
            ),
        });
    }

    let engine = FilterEngine::new(graph, workspace_root);
    let matched: HashSet<usize> = engine
        .evaluate(&exprs)
        .map_err(|err| LpmError::Workspace(format!("focus filter error: {err}")))?
        .into_iter()
        .collect();
    if matched.is_empty() {
        return Err(LpmError::Workspace(format!(
            "focus filter(s) [{}] matched no workspace members (run `lpm workspace focus --clear` to reset)",
            filters.join(", ")
        )));
    }

    // Expand matched members downward through internal workspace dependencies.
    let mut member_indices = matched.clone();
    let mut queue: VecDeque<usize> = matched.into_iter().collect();
    while let Some(idx) = queue.pop_front() {
        if let Some(deps) = graph.edges.get(idx) {
            for &dep_idx in deps {
                if member_indices.insert(dep_idx) {
                    queue.push_back(dep_idx);
                }
            }
        }
    }

    // Compute upward transitive dependents of the focused set that sit OUTSIDE
    // the focused set so agents know which consumers are unchecked.
    let mut visited_up: HashSet<usize> = member_indices.clone();
    let mut up_queue: VecDeque<usize> = member_indices.iter().copied().collect();
    let mut unchecked: BTreeSet<String> = BTreeSet::new();
    while let Some(idx) = up_queue.pop_front() {
        if let Some(revs) = graph.reverse_edges.get(idx) {
            for &rev_idx in revs {
                if visited_up.insert(rev_idx) {
                    if !member_indices.contains(&rev_idx)
                        && let Some(member) = graph.members.get(rev_idx)
                    {
                        unchecked.insert(member.name.clone());
                    }
                    up_queue.push_back(rev_idx);
                }
            }
        }
    }

    Ok(ResolvedWorkspaceFocus {
        active: true,
        source,
        filters,
        member_indices,
        workspace_member_count: total,
        unchecked_dependents: unchecked.into_iter().collect(),
    })
}

/// Resolve active worktree focus for a workspace (combining `LPM_FOCUS` and
/// `<workspace.root>/.lpm/focus.json`).
pub fn resolve_workspace_focus(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let (source, filters) = load_focus_spec(&workspace.root)?;
    resolve_focus_from_filters(&workspace.root, graph, source, filters)
}

/// Persist `<workspace.root>/.lpm/focus.json` atomically after validating that
/// `raw_filters` match at least one workspace member.
pub fn write_focus_file(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    raw_filters: &[String],
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let filters = validate_focus_filters(raw_filters)?;
    let resolved =
        resolve_focus_from_filters(&workspace.root, graph, FocusSource::File, filters.clone())?;
    let lpm_dir = workspace.root.join(".lpm");
    std::fs::create_dir_all(&lpm_dir).map_err(LpmError::Io)?;
    let payload = FocusFile {
        version: FOCUS_SCHEMA_VERSION,
        filters,
    };
    let json = serde_json::to_string_pretty(&payload)?;
    lpm_common::write_file_atomic(&focus_file_path(&workspace.root), format!("{json}\n"))
        .map_err(LpmError::Io)?;
    Ok(resolved)
}

/// Remove `<workspace.root>/.lpm/focus.json` if present. Returns `true` if a
/// file was removed.
pub fn clear_focus_file(workspace_root: &Path) -> Result<bool, LpmError> {
    let path = focus_file_path(workspace_root);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(LpmError::Io(err)),
    }
}

/// Remove `node_modules` directories of workspace members outside `focus`.
/// Never touches the workspace root's `node_modules` (root `.` is always in
/// focus). Returns sorted relative paths of pruned members.
pub fn prune_unfocused_node_modules(
    workspace: &Workspace,
    focus: &ResolvedWorkspaceFocus,
) -> Result<Vec<String>, LpmError> {
    if !focus.active {
        return Ok(Vec::new());
    }
    let mut pruned = Vec::new();
    for (idx, member) in workspace.members.iter().enumerate() {
        if focus.member_indices.contains(&idx)
            || lpm_workspace::is_same_directory(&workspace.root, &member.path)
        {
            continue;
        }
        let nm = member.path.join("node_modules");
        match std::fs::symlink_metadata(&nm) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || meta.is_file() {
                    std::fs::remove_file(&nm).map_err(LpmError::Io)?;
                } else {
                    std::fs::remove_dir_all(&nm).map_err(LpmError::Io)?;
                }
                pruned.push(relative_posix_path(&workspace.root, &member.path));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(LpmError::Io(err)),
        }
    }
    if !pruned.is_empty() {
        crate::install::sync_noop::remove_workspace_sync_noop_state(&workspace.root);
    }
    pruned.sort();
    Ok(pruned)
}

/// Return the minimal roots of an affected subgraph (affected members that have
/// no internal workspace dependency also in `affected`). Used to construct
/// concise `lpm workspace focus '...<seed>'` expansion commands.
pub fn minimal_affected_seeds(graph: &WorkspaceGraph, affected: &HashSet<usize>) -> HashSet<usize> {
    affected
        .iter()
        .copied()
        .filter(|&idx| {
            graph
                .edges
                .get(idx)
                .is_none_or(|deps| !deps.iter().any(|dep| affected.contains(dep)))
        })
        .collect()
}

/// Verify that every target in `requested_targets` is included in `focus`.
///
/// If any target sits outside `focus`, returns a structured
/// [`FocusExclusionError`] naming each excluded target (relative path and
/// package name) plus the exact `lpm workspace focus ...` command to expand
/// focus cleanly.
pub fn check_targets_within_focus(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    focus: &ResolvedWorkspaceFocus,
    requested_targets: &HashSet<usize>,
    changed_seeds: Option<&HashSet<usize>>,
    requested_all: bool,
) -> Result<(), Box<FocusExclusionError>> {
    if !focus.active {
        return Ok(());
    }
    let mut excluded: Vec<(String, String, usize)> = requested_targets
        .iter()
        .copied()
        .filter(|idx| !focus.member_indices.contains(idx))
        .filter_map(|idx| {
            let member = graph.members.get(idx)?;
            let rel = relative_posix_path(&workspace.root, &member.path);
            Some((rel, member.name.clone(), idx))
        })
        .collect();
    if excluded.is_empty() {
        return Ok(());
    }
    excluded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let excluded_paths: Vec<String> = excluded.iter().map(|(p, _, _)| p.clone()).collect();
    let excluded_members: Vec<String> = excluded.iter().map(|(_, n, _)| n.clone()).collect();
    let excluded_idx_set: HashSet<usize> = excluded.iter().map(|(_, _, idx)| *idx).collect();

    let expand_command = compute_expand_command(
        graph,
        focus,
        &excluded_members,
        &excluded_idx_set,
        changed_seeds,
        requested_all,
    );
    let formatted_excluded: Vec<String> = excluded
        .iter()
        .map(|(rel, name, _)| format!("{rel} ({name})"))
        .collect();
    let source_label = match focus.source {
        FocusSource::Env => FOCUS_ENV_VAR,
        FocusSource::File => FOCUS_FILE_REL_PATH,
        FocusSource::None => "focus",
    };
    let message = format!(
        "active worktree focus ({source_label}: [{}]) excludes required target(s): {}. Expand focus with: {expand_command}",
        focus.filters.join(", "),
        formatted_excluded.join(", "),
    );

    Err(Box::new(FocusExclusionError {
        excluded_members,
        excluded_paths,
        expand_command,
        message,
        focus: focus.to_envelope(),
    }))
}

/// Check whether a single project directory (for direct member commands like
/// `lpm run`, `lpm test`, `lpm check`, `lpm dev` invoked inside a member dir)
/// is inside the active worktree focus. Root `.` is always in focus.
pub fn check_project_dir_within_focus(
    project_dir: &Path,
) -> Result<Option<ResolvedWorkspaceFocus>, LpmError> {
    let Some(workspace) = lpm_workspace::discover_workspace(project_dir)
        .map_err(|err| LpmError::Workspace(err.to_string()))?
    else {
        return Ok(None);
    };
    if lpm_workspace::is_same_directory(&workspace.root, project_dir) {
        return Ok(None);
    }
    let graph = WorkspaceGraph::from_workspace(&workspace);
    let focus = resolve_workspace_focus(&workspace, &graph)?;
    if !focus.active {
        return Ok(Some(focus));
    }
    let Some(member_idx) = workspace
        .members
        .iter()
        .position(|member| lpm_workspace::is_same_directory(&member.path, project_dir))
    else {
        return Ok(Some(focus));
    };
    let requested = HashSet::from([member_idx]);
    check_targets_within_focus(&workspace, &graph, &focus, &requested, None, false)?;
    Ok(Some(focus))
}

fn compute_expand_command(
    graph: &WorkspaceGraph,
    focus: &ResolvedWorkspaceFocus,
    excluded_members: &[String],
    excluded_idx_set: &HashSet<usize>,
    changed_seeds: Option<&HashSet<usize>>,
    requested_all: bool,
) -> String {
    if requested_all && focus.source != FocusSource::Env {
        return "lpm workspace focus --clear".to_string();
    }

    // If `--affected` identified changed seed packages whose upward dependents
    // account for the excluded targets, suggest `...<seed>` (the exact
    // dependent-closure filter).
    if let Some(seeds) = changed_seeds {
        let mut covering_seeds: Vec<String> = Vec::new();
        let mut covered_excluded: HashSet<usize> = HashSet::new();
        let mut ordered_seeds: Vec<usize> = seeds.iter().copied().collect();
        ordered_seeds.sort_by(|&a, &b| {
            graph
                .members
                .get(a)
                .map(|m| m.name.as_str())
                .cmp(&graph.members.get(b).map(|m| m.name.as_str()))
        });
        for seed in ordered_seeds {
            let dependents = upward_closure(graph, seed);
            if excluded_idx_set.iter().any(|idx| dependents.contains(idx))
                && let Some(member) = graph.members.get(seed)
            {
                covering_seeds.push(format!("...{}", member.name));
                for idx in excluded_idx_set {
                    if dependents.contains(idx) {
                        covered_excluded.insert(*idx);
                    }
                }
            }
        }
        if !covering_seeds.is_empty() && covered_excluded.len() == excluded_idx_set.len() {
            let mut args: Vec<String> = Vec::new();
            // Include existing focus filters only if they aren't already inside
            // the union of the suggested `...<seed>` closures.
            let mut seed_union: HashSet<usize> = HashSet::new();
            for seed in seeds {
                seed_union.extend(upward_closure(graph, *seed));
            }
            if !focus.member_indices.is_subset(&seed_union) {
                for existing in &focus.filters {
                    args.push(shell_quote_filter(existing));
                }
            }
            for seed_filter in covering_seeds {
                args.push(shell_quote_filter(&seed_filter));
            }
            return format!("lpm workspace focus {}", args.join(" "));
        }
    }

    let mut args: Vec<String> = focus
        .filters
        .iter()
        .map(|f| shell_quote_filter(f))
        .collect();
    for name in excluded_members {
        let quoted = shell_quote_filter(name);
        if !args.contains(&quoted) {
            args.push(quoted);
        }
    }
    format!("lpm workspace focus {}", args.join(" "))
}

fn upward_closure(graph: &WorkspaceGraph, seed: usize) -> HashSet<usize> {
    let mut visited = HashSet::from([seed]);
    let mut queue = VecDeque::from([seed]);
    while let Some(idx) = queue.pop_front() {
        if let Some(revs) = graph.reverse_edges.get(idx) {
            for &rev in revs {
                if visited.insert(rev) {
                    queue.push_back(rev);
                }
            }
        }
    }
    visited
}

fn shell_quote_filter(filter: &str) -> String {
    if filter
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '-' | '_' | '.'))
        && !filter.starts_with("...")
        && !filter.ends_with("...")
    {
        filter.to_string()
    } else {
        format!("'{}'", filter.replace('\'', "'\\''"))
    }
}

pub fn relative_posix_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() { ".".to_string() } else { s }
}

/// Read sibling worktree's `.lpm/focus.json` best-effort (never failing the
/// caller's `lpm workspace context`). Returns focused filter strings if active.
pub fn read_sibling_focus_filters_best_effort(worktree_root: &Path) -> Vec<String> {
    read_focus_file(worktree_root)
        .ok()
        .flatten()
        .map(|f| f.filters)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_workspace(dir: &Path) -> (Workspace, WorkspaceGraph) {
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"mono","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        for (rel, name, deps) in [
            ("packages/core", "@acme/core", vec![]),
            ("apps/web", "@acme/web", vec![("@acme/core", "workspace:*")]),
            (
                "apps/admin",
                "@acme/admin",
                vec![("@acme/core", "workspace:*")],
            ),
            ("apps/docs", "@acme/docs", vec![]),
        ] {
            let member_dir = dir.join(rel);
            std::fs::create_dir_all(&member_dir).unwrap();
            let deps_map: HashMap<&str, &str> = deps.into_iter().collect();
            let pkg = serde_json::json!({
                "name": name,
                "version": "1.0.0",
                "dependencies": deps_map,
            });
            std::fs::write(
                member_dir.join("package.json"),
                serde_json::to_string_pretty(&pkg).unwrap(),
            )
            .unwrap();
        }
        let ws = lpm_workspace::discover_workspace(dir).unwrap().unwrap();
        let graph = WorkspaceGraph::from_workspace(&ws);
        (ws, graph)
    }

    #[test]
    fn focus_expands_downward_deps_and_reports_unchecked_dependents() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        let focus = resolve_focus_from_filters(
            &ws.root,
            &graph,
            FocusSource::File,
            vec!["@acme/web".to_string()],
        )
        .unwrap();
        assert!(focus.active);
        assert_eq!(
            focus.focused_member_names(&graph),
            vec!["@acme/core", "@acme/web"]
        );
        assert_eq!(focus.unchecked_dependents, vec!["@acme/admin"]);

        let core_idx = graph
            .members
            .iter()
            .position(|m| m.name == "@acme/core")
            .unwrap();
        let web_idx = graph
            .members
            .iter()
            .position(|m| m.name == "@acme/web")
            .unwrap();
        let admin_idx = graph
            .members
            .iter()
            .position(|m| m.name == "@acme/admin")
            .unwrap();

        let requested = HashSet::from([core_idx, web_idx, admin_idx]);
        let seeds = HashSet::from([core_idx]);
        let err = check_targets_within_focus(&ws, &graph, &focus, &requested, Some(&seeds), false)
            .unwrap_err();
        assert_eq!(err.excluded_members, vec!["@acme/admin"]);
        assert_eq!(err.excluded_paths, vec!["apps/admin"]);
        assert_eq!(err.expand_command, "lpm workspace focus '...@acme/core'");
        assert!(err.message.contains("apps/admin"), "{}", err.message);
        assert!(err.message.contains("...@acme/core"), "{}", err.message);
    }

    #[test]
    fn focus_rejects_git_ref_filters_and_empty_matches() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        let git_ref_err = validate_focus_filters(&["[origin/main]".to_string()]).unwrap_err();
        assert!(git_ref_err.to_string().contains("git-ref"), "{git_ref_err}");

        let no_match = write_focus_file(&ws, &graph, &["@acme/missing".to_string()]).unwrap_err();
        assert!(
            no_match
                .to_string()
                .contains("matched no workspace members"),
            "{no_match}"
        );
    }

    #[test]
    fn focus_file_write_read_clear_and_prune_leave_root_and_focused_intact() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        std::fs::create_dir_all(ws.root.join("node_modules/root-pkg")).unwrap();
        std::fs::create_dir_all(ws.root.join("apps/web/node_modules/web-pkg")).unwrap();
        std::fs::create_dir_all(ws.root.join("apps/admin/node_modules/admin-pkg")).unwrap();
        std::fs::create_dir_all(ws.root.join("packages/core/node_modules/core-pkg")).unwrap();

        let written = write_focus_file(&ws, &graph, &["@acme/web".to_string()]).unwrap();
        let read_back = read_focus_file(&ws.root).unwrap().unwrap();
        assert_eq!(read_back.filters, vec!["@acme/web"]);

        // Switching focus without --prune leaves admin node_modules intact.
        assert!(ws.root.join("apps/admin/node_modules").is_dir());

        // Pruning removes only unfocused member node_modules, never root or focused closure.
        let pruned = prune_unfocused_node_modules(&ws, &written).unwrap();
        assert_eq!(pruned, vec!["apps/admin"]);
        assert!(ws.root.join("node_modules/root-pkg").is_dir());
        assert!(ws.root.join("apps/web/node_modules/web-pkg").is_dir());
        assert!(ws.root.join("packages/core/node_modules/core-pkg").is_dir());
        assert!(!ws.root.join("apps/admin/node_modules").exists());

        assert!(clear_focus_file(&ws.root).unwrap());
        assert!(read_focus_file(&ws.root).unwrap().is_none());
    }
}
