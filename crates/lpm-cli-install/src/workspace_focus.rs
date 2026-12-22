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
    let mut out = Vec::new();
    let mut current = String::new();
    let mut brace_depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '{' => {
                brace_depth += 1;
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if brace_depth == 0 => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
                current.clear();
            }
            c if c.is_whitespace() && brace_depth == 0 => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

/// Cheap pre-check without workspace discovery or JSON parsing: returns `true`
/// if `LPM_FOCUS` is set (even if invalid/non-UTF-8) or an ancestor project
/// holds a `.lpm/focus.json` entry (or a symlinked `.lpm` directory belonging
/// to this project's workspace root).
pub fn has_potential_focus_near(dir: &Path) -> bool {
    if let Some(raw_env) = std::env::var_os(FOCUS_ENV_VAR)
        && raw_env.to_str().is_none_or(|s| !s.trim().is_empty())
    {
        return true;
    }
    let mut saw_any_hint = false;
    for ancestor in dir.ancestors() {
        let state_dir = ancestor.join(lpm_common::PROJECT_STATE_DIR);
        if let Ok(meta) = std::fs::symlink_metadata(&state_dir) {
            if lpm_common::symlink::is_symlink_or_junction(&meta) {
                // Only treat a symlinked `.lpm` as potential workspace focus
                // when it sits in a project directory (avoiding a symlinked
                // `~/.lpm` user home penalizing every unfocused project).
                if ancestor.join("package.json").is_file() {
                    saw_any_hint = true;
                    break;
                }
            } else if meta.is_dir()
                && std::fs::symlink_metadata(state_dir.join("focus.json")).is_ok()
            {
                saw_any_hint = true;
                break;
            }
        }
    }
    if !saw_any_hint {
        return false;
    }
    // Inspect `dir`'s actual workspace root directly so a stray member-local
    // `.lpm/focus.json` cannot shadow an active workspace root focus, while a
    // nested standalone repo or unfocused nested workspace keeps the fast lane.
    match lpm_workspace::find_workspace_root(dir) {
        Ok(Some(ws_root)) => {
            let state_dir = ws_root.join(lpm_common::PROJECT_STATE_DIR);
            match std::fs::symlink_metadata(&state_dir) {
                Ok(meta) => {
                    lpm_common::symlink::is_symlink_or_junction(&meta)
                        || (meta.is_dir()
                            && std::fs::symlink_metadata(state_dir.join("focus.json")).is_ok())
                }
                Err(_) => false,
            }
        }
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Read `<workspace_root>/.lpm/focus.json` safely (refusing symlinked `.lpm`
/// or symlinked `focus.json`, bounded size). Returns `Ok(None)` when absent.
pub fn read_focus_file(workspace_root: &Path) -> Result<Option<FocusFile>, LpmError> {
    use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
    use std::io::Read as _;

    let path = focus_file_path(workspace_root);
    let root_dir = cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
        .map_err(|err| {
            LpmError::Workspace(format!(
                "failed to open workspace root {}: {err}",
                workspace_root.display()
            ))
        })?;

    let state_dir = match root_dir.open_dir_nofollow(lpm_common::PROJECT_STATE_DIR) {
        Ok(dir) => dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(LpmError::Workspace(format!(
                "refusing non-directory or linked state directory at {}: {err}",
                workspace_root.join(lpm_common::PROJECT_STATE_DIR).display()
            )));
        }
    };
    let state_meta = state_dir.dir_metadata().map_err(|err| {
        LpmError::Workspace(format!(
            "failed to inspect {}: {err}",
            workspace_root.join(lpm_common::PROJECT_STATE_DIR).display()
        ))
    })?;
    let state_path = workspace_root.join(lpm_common::PROJECT_STATE_DIR);
    if !state_meta.is_dir()
        || state_meta.file_type().is_symlink()
        || std::fs::symlink_metadata(&state_path)
            .is_ok_and(|m| lpm_common::symlink::is_symlink_or_junction(&m))
    {
        return Err(LpmError::Workspace(format!(
            "refusing linked state directory at {}",
            state_path.display()
        )));
    }

    let meta = match state_dir.symlink_metadata("focus.json") {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(LpmError::Workspace(format!(
                "failed to inspect {}: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || std::fs::symlink_metadata(&path)
            .is_ok_and(|m| lpm_common::symlink::is_symlink_or_junction(&m))
    {
        return Err(LpmError::Workspace(format!(
            "{} must be a regular file (run `lpm workspace focus --clear` to reset)",
            path.display()
        )));
    }
    if meta.len() > lpm_common::STATE_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Workspace(format!(
            "{} exceeds maximum size limit ({} bytes); run `lpm workspace focus --clear` to reset",
            path.display(),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES
        )));
    }

    let mut opts = cap_std::fs::OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    let file = state_dir.open_with("focus.json", &opts).map_err(|err| {
        LpmError::Workspace(format!(
            "failed to read {}: {err} (run `lpm workspace focus --clear` to reset)",
            path.display()
        ))
    })?;
    let mut raw_bytes = Vec::new();
    file.into_std()
        .take(lpm_common::STATE_FILE_SIZE_CAP_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|err| {
            LpmError::Workspace(format!(
                "failed to read {}: {err} (run `lpm workspace focus --clear` to reset)",
                path.display()
            ))
        })?;
    if raw_bytes.len() as u64 > lpm_common::STATE_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Workspace(format!(
            "{} exceeds maximum size limit ({} bytes); run `lpm workspace focus --clear` to reset",
            path.display(),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES
        )));
    }
    let raw = String::from_utf8(raw_bytes).map_err(|err| {
        LpmError::Workspace(format!(
            "invalid UTF-8 in {}: {err} (run `lpm workspace focus --clear` to reset)",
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
    if let Some(raw_os) = std::env::var_os(FOCUS_ENV_VAR) {
        let raw_env = raw_os.into_string().map_err(|_| {
            LpmError::Config(format!("invalid {FOCUS_ENV_VAR}: value is not valid UTF-8"))
        })?;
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

/// Evaluate focus filters against `workspace` and `graph`, expanding matched
/// members AND root `.`'s own internal workspace dependencies downward through
/// transitive workspace dependencies so install, gate, `member_count`, and
/// `--prune` share one unified closure.
pub fn resolve_focus_from_filters(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    source: FocusSource,
    filters: Vec<String>,
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    resolve_focus_from_filters_inner(workspace, graph, source, filters, true)
}

fn resolve_focus_from_filters_inner(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    source: FocusSource,
    filters: Vec<String>,
    compute_unchecked_dependents: bool,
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

    let engine = FilterEngine::new(graph, &workspace.root);
    // Reject mistyped positive filters individually so `workspace focus a typo --prune`
    // cannot silently persist an unmatched filter and delete intended members.
    for (expr, raw_filter) in exprs.iter().zip(&filters) {
        if !raw_filter.trim_start().starts_with('!') {
            let single = engine
                .evaluate(std::slice::from_ref(expr))
                .map_err(|err| LpmError::Workspace(format!("focus filter error: {err}")))?;
            if single.is_empty() {
                return Err(LpmError::Workspace(format!(
                    "focus filter {raw_filter:?} matched no workspace members (run `lpm workspace focus --clear` to reset)"
                )));
            }
        }
    }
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

    // Seed closure with matched members plus root `.`'s own internal workspace
    // dependencies (since root `.` is always in focus), then expand downward
    // through BOTH `WorkspaceGraph` name edges and `WorkspaceLinkGraph` edges
    // (`link:`, `file:`, aliased `workspace:`, and lockfile-recorded links) so
    // install, gates, `--prune`, and `verify-deps` share the exact same closure.
    let mut member_indices = matched.clone();
    let mut queue: VecDeque<usize> = matched.into_iter().collect();
    for dep_name in workspace
        .root_package
        .dependencies
        .keys()
        .chain(workspace.root_package.dev_dependencies.keys())
        .chain(workspace.root_package.optional_dependencies.keys())
    {
        if let Some(&dep_idx) = graph.name_to_idx.get(dep_name.as_str())
            && member_indices.insert(dep_idx)
        {
            queue.push_back(dep_idx);
        }
    }

    let ws_arc = std::sync::Arc::new(workspace.clone());
    let mut link_graph =
        crate::install::member_closure::WorkspaceLinkGraph::new(&ws_arc, Default::default())?;
    for &linked in link_graph.links(crate::install::member_closure::ROOT) {
        if linked > 0 && member_indices.insert(linked - 1) {
            queue.push_back(linked - 1);
        }
    }
    while let Some(idx) = queue.pop_front() {
        if let Some(deps) = graph.edges.get(idx) {
            for &dep_idx in deps {
                if member_indices.insert(dep_idx) {
                    queue.push_back(dep_idx);
                }
            }
        }
        for &linked in link_graph.links(idx + 1) {
            if linked > 0 && member_indices.insert(linked - 1) {
                queue.push_back(linked - 1);
            }
        }
    }

    let mut unchecked: BTreeSet<String> = BTreeSet::new();
    if compute_unchecked_dependents {
        // Build reverse link-graph edges across all workspace members so excluded
        // consumers connected via `link:`, `file:`, or aliased `workspace:` specs
        // are also reported in `unchecked_dependents`.
        let mut reverse_link_edges: Vec<Vec<usize>> = vec![Vec::new(); total];
        for consumer_idx in 0..total {
            for &linked in link_graph.links(consumer_idx + 1) {
                if linked > 0 {
                    let provider_idx = linked - 1;
                    if provider_idx < total {
                        reverse_link_edges[provider_idx].push(consumer_idx);
                    }
                }
            }
        }

        // Compute upward transitive dependents of the focused set that sit OUTSIDE
        // the focused set so agents know which consumers are unchecked.
        let mut visited_up: HashSet<usize> = member_indices.clone();
        let mut up_queue: VecDeque<usize> = member_indices.iter().copied().collect();
        while let Some(idx) = up_queue.pop_front() {
            let name_revs = graph.reverse_edges.get(idx).map_or(&[][..], Vec::as_slice);
            let link_revs = reverse_link_edges.get(idx).map_or(&[][..], Vec::as_slice);
            for &rev_idx in name_revs.iter().chain(link_revs.iter()) {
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

/// Resolve active worktree focus for hot-path gates (skips computing
/// `unchecked_dependents` across all workspace members).
pub fn resolve_workspace_focus_for_gate(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let (source, filters) = load_focus_spec(&workspace.root)?;
    resolve_focus_from_filters_inner(workspace, graph, source, filters, false)
}

/// Resolve active worktree focus for a workspace (combining `LPM_FOCUS` and
/// `<workspace.root>/.lpm/focus.json`).
pub fn resolve_workspace_focus(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let (source, filters) = load_focus_spec(&workspace.root)?;
    resolve_focus_from_filters_inner(workspace, graph, source, filters, true)
}

/// Persist `<workspace.root>/.lpm/focus.json` atomically without following
/// symlinks after validating that `raw_filters` match at least one member.
pub fn write_focus_file(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    raw_filters: &[String],
) -> Result<ResolvedWorkspaceFocus, LpmError> {
    let filters = validate_focus_filters(raw_filters)?;
    let resolved =
        resolve_focus_from_filters(workspace, graph, FocusSource::File, filters.clone())?;
    let root_dir =
        cap_std::fs::Dir::open_ambient_dir(&workspace.root, cap_std::ambient_authority())
            .map_err(LpmError::Io)?;
    let state_dir = lpm_common::ensure_project_state_dir_in(&root_dir, &workspace.root)
        .map_err(LpmError::Io)?;
    let payload = FocusFile {
        version: FOCUS_SCHEMA_VERSION,
        filters,
    };
    let json = serde_json::to_string_pretty(&payload)?;
    let content = format!("{json}\n");
    lpm_common::write_file_atomic_in_dir_with(
        &state_dir,
        std::ffi::OsStr::new("focus.json"),
        |file| -> Result<(), LpmError> {
            use std::io::Write as _;
            file.write_all(content.as_bytes()).map_err(LpmError::Io)
        },
    )?;
    // Invalidate full-workspace sync-noop state so the next `lpm install`
    // honors the updated focus and emits the `"focus"` envelope.
    crate::install::sync_noop::remove_workspace_sync_noop_state(&workspace.root);
    Ok(resolved)
}

/// Remove `<workspace.root>/.lpm/focus.json` safely without following symlinks.
/// Returns `true` if an entry was removed.
pub fn clear_focus_file(workspace_root: &Path) -> Result<bool, LpmError> {
    use cap_fs_ext::DirExt as _;

    let root_dir = cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
        .map_err(LpmError::Io)?;
    let state_dir = match root_dir.open_dir_nofollow(lpm_common::PROJECT_STATE_DIR) {
        Ok(dir) => dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(LpmError::Workspace(format!(
                "refusing to clear focus inside non-directory or linked state directory {}: {err}",
                workspace_root.join(lpm_common::PROJECT_STATE_DIR).display()
            )));
        }
    };
    let state_meta = state_dir.dir_metadata().map_err(LpmError::Io)?;
    let state_path = workspace_root.join(lpm_common::PROJECT_STATE_DIR);
    if !state_meta.is_dir()
        || state_meta.file_type().is_symlink()
        || std::fs::symlink_metadata(&state_path)
            .is_ok_and(|m| lpm_common::symlink::is_symlink_or_junction(&m))
    {
        return Err(LpmError::Workspace(format!(
            "refusing to clear focus inside linked state directory {}",
            state_path.display()
        )));
    }
    let meta = match state_dir.symlink_metadata("focus.json") {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(LpmError::Io(err)),
    };
    let focus_path = focus_file_path(workspace_root);
    let host_meta = std::fs::symlink_metadata(&focus_path).ok();
    let is_link = meta.file_type().is_symlink()
        || host_meta
            .as_ref()
            .is_some_and(lpm_common::symlink::is_symlink_or_junction);
    if meta.is_dir() && !is_link {
        return Err(LpmError::Workspace(format!(
            "cannot clear {}: path is a directory; remove it manually",
            focus_path.display()
        )));
    }
    if is_link {
        lpm_common::symlink::remove_path_entry(&focus_path).map_err(LpmError::Io)?;
    } else {
        state_dir.remove_file("focus.json").map_err(LpmError::Io)?;
    }
    crate::install::sync_noop::remove_workspace_sync_noop_state(workspace_root);
    Ok(true)
}

/// Remove `node_modules` directories of workspace members outside `focus`.
/// Never touches the workspace root's `node_modules` (root `.` is always in
/// focus), and walks every relative directory component from `workspace.root`
/// without following symlinks or junctions so a swapped member directory can
/// never redirect deletion outside the workspace.
pub fn prune_unfocused_node_modules(
    workspace: &Workspace,
    focus: &ResolvedWorkspaceFocus,
) -> Result<Vec<String>, LpmError> {
    use cap_fs_ext::DirExt as _;

    if !focus.active {
        return Ok(Vec::new());
    }
    let root_dir =
        cap_std::fs::Dir::open_ambient_dir(&workspace.root, cap_std::ambient_authority())
            .map_err(LpmError::Io)?;
    let canon_root = workspace
        .root
        .canonicalize()
        .unwrap_or_else(|_| workspace.root.clone());

    let mut pruned = Vec::new();
    for (idx, member) in workspace.members.iter().enumerate() {
        if focus.member_indices.contains(&idx)
            || lpm_workspace::is_same_directory(&workspace.root, &member.path)
        {
            continue;
        }
        let rel = member
            .path
            .strip_prefix(&workspace.root)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                member
                    .path
                    .canonicalize()
                    .ok()
                    .and_then(|c| c.strip_prefix(&canon_root).ok().map(Path::to_path_buf))
            });
        let Some(rel) = rel else {
            continue;
        };

        // Walk each path segment strictly relative to `root_dir` without
        // following symlinks or Windows directory junctions.
        let mut current = root_dir.try_clone().map_err(LpmError::Io)?;
        let mut current_host = workspace.root.clone();
        let mut walk_ok = true;
        for component in rel.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(seg) => {
                    current_host.push(seg);
                    let seg_meta = match current.symlink_metadata(seg) {
                        Ok(meta) => meta,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            walk_ok = false;
                            break;
                        }
                        Err(err) => return Err(LpmError::Io(err)),
                    };
                    if lpm_common::symlink::cap_metadata_is_link(&seg_meta) {
                        return Err(LpmError::Workspace(format!(
                            "refusing to prune through linked workspace member path {}",
                            current_host.display()
                        )));
                    }
                    match current.open_dir_nofollow(seg) {
                        Ok(next) => {
                            let meta = next.dir_metadata().map_err(LpmError::Io)?;
                            if !meta.is_dir() || lpm_common::symlink::cap_metadata_is_link(&meta) {
                                return Err(LpmError::Workspace(format!(
                                    "refusing to prune through linked workspace member path {}",
                                    current_host.display()
                                )));
                            }
                            current = next;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            walk_ok = false;
                            break;
                        }
                        Err(err) => return Err(LpmError::Io(err)),
                    }
                }
                _ => {
                    walk_ok = false;
                    break;
                }
            }
        }
        if !walk_ok {
            continue;
        }

        let nm_meta = match current.symlink_metadata("node_modules") {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(LpmError::Io(err)),
        };
        if lpm_common::symlink::cap_metadata_is_link(&nm_meta) {
            lpm_common::symlink::cap_remove_link(
                &current,
                std::ffi::OsStr::new("node_modules"),
                &nm_meta,
            )
            .map_err(LpmError::Io)?;
        } else if nm_meta.is_dir() {
            current
                .remove_dir_all("node_modules")
                .map_err(LpmError::Io)?;
        } else {
            current.remove_file("node_modules").map_err(LpmError::Io)?;
        }
        pruned.push(relative_posix_path(&workspace.root, &member.path));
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
        &workspace.root,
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

fn normalize_target_path_for_focus(base_dir: &Path, raw: &Path) -> PathBuf {
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    };
    // Strip glob suffixes (first component containing `*`, `?`, `[`, or `{`)
    // and lexically collapse `.` / `..` so non-existent or glob targets map to
    // the exact directory subtree they cover.
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::Prefix(p) => normalized.push(p.as_os_str()),
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = normalized.pop();
            }
            std::path::Component::Normal(seg) => {
                if let Some(s) = seg.to_str()
                    && (s.contains('*') || s.contains('?') || s.contains('[') || s.contains('{'))
                {
                    break;
                }
                normalized.push(seg);
            }
        }
    }
    if let Ok(canon) = normalized.canonicalize() {
        return canon;
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = normalized.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return normalized;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return normalized;
        };
        cur = parent;
    }
    let mut out = cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
    for seg in suffix.into_iter().rev() {
        out.push(seg);
    }
    out
}

/// Check `project_dir` plus optional positional file/directory/glob targets
/// against the active worktree focus of `project_dir`'s workspace.
///
/// Anchors strictly on `project_dir`'s workspace (so foreign-workspace targets
/// cannot bypass or hijack the check), canonicalizes concrete files (so a
/// symlink inside a focused member pointing into an excluded member is caught),
/// and expands non-root directory/glob prefixes to any workspace members they
/// cover (so `lpm fmt apps` or `lpm fmt 'apps/*/src/**'` fails closed when an
/// unfocused member sits under `apps/`).
pub fn check_paths_within_focus(
    project_dir: &Path,
    target_paths: &[PathBuf],
) -> Result<Option<ResolvedWorkspaceFocus>, LpmError> {
    if !has_potential_focus_near(project_dir) {
        return Ok(None);
    }
    let Some(workspace) = lpm_workspace::discover_workspace(project_dir)
        .map_err(|err| LpmError::Workspace(err.to_string()))?
    else {
        return Ok(None);
    };
    let graph = WorkspaceGraph::from_workspace(&workspace);
    let focus = resolve_workspace_focus_for_gate(&workspace, &graph)?;
    if !focus.active {
        return Ok(Some(focus));
    }
    check_paths_within_resolved_focus(&workspace, &graph, &focus, project_dir, target_paths)?;
    Ok(Some(focus))
}

/// Check `project_dir` plus positional targets against an already-resolved
/// workspace focus without re-discovering the workspace.
pub fn check_paths_within_resolved_focus(
    workspace: &Workspace,
    graph: &WorkspaceGraph,
    focus: &ResolvedWorkspaceFocus,
    project_dir: &Path,
    target_paths: &[PathBuf],
) -> Result<(), LpmError> {
    if !focus.active {
        return Ok(());
    }
    let canon_ws_root = workspace
        .root
        .canonicalize()
        .unwrap_or_else(|_| workspace.root.clone());
    let mut canon_members: Vec<(usize, PathBuf)> = workspace
        .members
        .iter()
        .enumerate()
        .map(|(idx, member)| {
            let canon = member
                .path
                .canonicalize()
                .unwrap_or_else(|_| member.path.clone());
            (idx, canon)
        })
        .collect();
    canon_members.sort_by_key(|(_, path)| std::cmp::Reverse(path.as_os_str().len()));

    let mut requested = HashSet::new();
    let canon_project = normalize_target_path_for_focus(project_dir, Path::new("."));
    if canon_project != canon_ws_root
        && canon_project.starts_with(&canon_ws_root)
        && let Some((member_idx, _)) = canon_members
            .iter()
            .find(|(_, member_path)| canon_project.starts_with(member_path))
    {
        requested.insert(*member_idx);
    }

    for target in target_paths {
        let canon_target = normalize_target_path_for_focus(project_dir, target);
        if !canon_target.starts_with(&canon_ws_root) {
            continue;
        }
        if canon_target == canon_ws_root {
            continue;
        }
        if let Some((member_idx, _)) = canon_members
            .iter()
            .find(|(_, member_path)| canon_target.starts_with(member_path))
        {
            requested.insert(*member_idx);
        } else {
            for (member_idx, member_path) in &canon_members {
                if member_path.starts_with(&canon_target) {
                    requested.insert(*member_idx);
                }
            }
        }
    }

    if !requested.is_empty() {
        check_targets_within_focus(workspace, graph, focus, &requested, None, false)?;
    }
    Ok(())
}

/// Check whether a single project directory (or any subdirectory of a member)
/// is inside the active worktree focus. Root `.` is always in focus.
pub fn check_project_dir_within_focus(
    project_dir: &Path,
) -> Result<Option<ResolvedWorkspaceFocus>, LpmError> {
    check_paths_within_focus(project_dir, &[])
}

/// Check multiple project/service directories against active worktree focus in
/// a single workspace discovery pass, aggregating any excluded members.
pub fn check_project_dirs_within_focus(
    project_dirs: &[PathBuf],
) -> Result<Option<ResolvedWorkspaceFocus>, LpmError> {
    if project_dirs.is_empty() || !project_dirs.iter().any(|dir| has_potential_focus_near(dir)) {
        return Ok(None);
    }
    // Anchor workspace discovery on `project_dirs[0]` when it belongs to a
    // workspace, falling back to deterministic sorted order for multi-service
    // sets (e.g. `dev` services).
    let mut discovered = lpm_workspace::discover_workspace(&project_dirs[0])
        .map_err(|err| LpmError::Workspace(err.to_string()))?;
    let mut ordered_dirs = project_dirs.to_vec();
    ordered_dirs.sort();
    ordered_dirs.dedup();
    if discovered.is_none() {
        for dir in &ordered_dirs {
            if let Some(ws) = lpm_workspace::discover_workspace(dir)
                .map_err(|err| LpmError::Workspace(err.to_string()))?
            {
                discovered = Some(ws);
                break;
            }
        }
    }
    let Some(workspace) = discovered else {
        return Ok(None);
    };
    let graph = WorkspaceGraph::from_workspace(&workspace);
    let focus = resolve_workspace_focus_for_gate(&workspace, &graph)?;
    if !focus.active {
        return Ok(Some(focus));
    }

    let canon_ws_root = workspace
        .root
        .canonicalize()
        .unwrap_or_else(|_| workspace.root.clone());
    let mut canon_members: Vec<(usize, PathBuf)> = workspace
        .members
        .iter()
        .enumerate()
        .map(|(idx, member)| {
            let canon = member
                .path
                .canonicalize()
                .unwrap_or_else(|_| member.path.clone());
            (idx, canon)
        })
        .collect();
    canon_members.sort_by_key(|(_, path)| std::cmp::Reverse(path.as_os_str().len()));

    let mut requested = HashSet::new();
    for dir in &ordered_dirs {
        let canon_dir = normalize_target_path_for_focus(dir, Path::new("."));
        if canon_dir == canon_ws_root || !canon_dir.starts_with(&canon_ws_root) {
            continue;
        }
        if let Some((member_idx, _)) = canon_members
            .iter()
            .find(|(_, member_path)| canon_dir.starts_with(member_path))
        {
            requested.insert(*member_idx);
        }
    }
    if !requested.is_empty() {
        check_targets_within_focus(&workspace, &graph, &focus, &requested, None, false)?;
    }
    Ok(Some(focus))
}

fn format_focus_command(
    workspace_root: &Path,
    source: FocusSource,
    filters: &[String],
    clear_all: bool,
) -> String {
    if clear_all {
        return match source {
            FocusSource::Env => {
                if focus_file_path(workspace_root).exists() {
                    format!("unset {FOCUS_ENV_VAR} && lpm workspace focus --clear")
                } else {
                    format!("unset {FOCUS_ENV_VAR}")
                }
            }
            FocusSource::File | FocusSource::None => "lpm workspace focus --clear".to_string(),
        };
    }
    match source {
        FocusSource::Env => format!("{FOCUS_ENV_VAR}={}", shell_quote_filter(&filters.join(","))),
        FocusSource::File | FocusSource::None => {
            let quoted: Vec<String> = filters.iter().map(|f| shell_quote_filter(f)).collect();
            format!("lpm workspace focus {}", quoted.join(" "))
        }
    }
}

fn compute_expand_command(
    workspace_root: &Path,
    graph: &WorkspaceGraph,
    focus: &ResolvedWorkspaceFocus,
    excluded_members: &[String],
    excluded_idx_set: &HashSet<usize>,
    changed_seeds: Option<&HashSet<usize>>,
    requested_all: bool,
) -> String {
    if requested_all {
        return format_focus_command(workspace_root, focus.source, &[], true);
    }

    // Preserve existing positive filters; drop any `!` negation filters so
    // appending newly required members is not negated away by FilterEngine.
    let positive_existing: Vec<String> = focus
        .filters
        .iter()
        .filter(|f| !f.trim_start().starts_with('!'))
        .cloned()
        .collect();

    if let Some(seeds) = changed_seeds {
        let mut covering_seeds: Vec<String> = Vec::new();
        let mut covering_seed_union: HashSet<usize> = HashSet::new();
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
                covering_seed_union.extend(&dependents);
                for idx in excluded_idx_set {
                    if dependents.contains(idx) {
                        covered_excluded.insert(*idx);
                    }
                }
            }
        }
        if !covering_seeds.is_empty() && covered_excluded.len() == excluded_idx_set.len() {
            let mut next_filters: Vec<String> = Vec::new();
            if !focus.member_indices.is_subset(&covering_seed_union) {
                next_filters.extend(positive_existing);
            }
            for seed_filter in covering_seeds {
                if !next_filters.contains(&seed_filter) {
                    next_filters.push(seed_filter);
                }
            }
            return format_focus_command(workspace_root, focus.source, &next_filters, false);
        }
    }

    let mut next_filters = positive_existing;
    for name in excluded_members {
        if !next_filters.contains(name) {
            next_filters.push(name.clone());
        }
    }
    format_focus_command(workspace_root, focus.source, &next_filters, false)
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
            &ws,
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

    #[test]
    fn focus_includes_root_workspace_dependencies_and_preserves_them_on_prune() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","private":true,"workspaces":["packages/*","apps/*"],"devDependencies":{"@acme/tooling":"workspace:*"}}"#,
        )
        .unwrap();
        for (rel, name) in [
            ("packages/core", "@acme/core"),
            ("packages/tooling", "@acme/tooling"),
            ("apps/admin", "@acme/admin"),
        ] {
            let member_dir = dir.path().join(rel);
            std::fs::create_dir_all(member_dir.join("node_modules/pkg")).unwrap();
            std::fs::write(
                member_dir.join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
        }
        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .unwrap();
        let graph = WorkspaceGraph::from_workspace(&ws);

        let focus = write_focus_file(&ws, &graph, &["@acme/core".to_string()]).unwrap();
        assert_eq!(
            focus.focused_member_names(&graph),
            vec!["@acme/core", "@acme/tooling"]
        );
        let pruned = prune_unfocused_node_modules(&ws, &focus).unwrap();
        assert_eq!(pruned, vec!["apps/admin"]);
        assert!(ws.root.join("packages/tooling/node_modules").is_dir());
    }

    #[test]
    fn parse_env_filters_preserves_commas_inside_brace_literals() {
        assert_eq!(
            parse_env_filters("{./apps/web,./apps/admin},@acme/core"),
            vec!["{./apps/web,./apps/admin}", "@acme/core"]
        );
    }

    #[test]
    fn expand_command_preserves_active_filters_on_multi_seed_and_handles_env_and_negations() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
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
        let docs_idx = graph
            .members
            .iter()
            .position(|m| m.name == "@acme/docs")
            .unwrap();

        // Multi-seed: focus is [@acme/web, @acme/docs]; seeds are core + docs.
        // Only core covers excluded admin, so @acme/docs must NOT be dropped.
        let focus = resolve_focus_from_filters(
            &ws,
            &graph,
            FocusSource::File,
            vec!["@acme/web".to_string(), "@acme/docs".to_string()],
        )
        .unwrap();
        let requested = HashSet::from([core_idx, web_idx, admin_idx, docs_idx]);
        let seeds = HashSet::from([core_idx, docs_idx]);
        let err = check_targets_within_focus(&ws, &graph, &focus, &requested, Some(&seeds), false)
            .unwrap_err();
        assert!(
            err.expand_command.contains("@acme/docs")
                && err.expand_command.contains("...@acme/core"),
            "got: {}",
            err.expand_command
        );

        // Env source emits LPM_FOCUS=... (and unset LPM_FOCUS for requested_all).
        let env_focus = resolve_focus_from_filters(
            &ws,
            &graph,
            FocusSource::Env,
            vec!["@acme/web".to_string()],
        )
        .unwrap();
        let env_err =
            check_targets_within_focus(&ws, &graph, &env_focus, &requested, Some(&seeds), false)
                .unwrap_err();
        assert!(
            env_err.expand_command.starts_with("LPM_FOCUS="),
            "got: {}",
            env_err.expand_command
        );
        let env_all_err =
            check_targets_within_focus(&ws, &graph, &env_focus, &requested, None, true)
                .unwrap_err();
        assert_eq!(env_all_err.expand_command, "unset LPM_FOCUS");

        // Negation filters are dropped from the suggested expansion command.
        let neg_focus = resolve_focus_from_filters(
            &ws,
            &graph,
            FocusSource::File,
            vec!["@acme/*".to_string(), "!@acme/admin".to_string()],
        )
        .unwrap();
        let neg_err = check_targets_within_focus(
            &ws,
            &graph,
            &neg_focus,
            &HashSet::from([admin_idx]),
            None,
            false,
        )
        .unwrap_err();
        assert!(
            !neg_err.expand_command.contains("!@acme/admin"),
            "got: {}",
            neg_err.expand_command
        );
    }

    #[test]
    fn project_dir_focus_gate_rejects_subdirectories_of_excluded_members() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        write_focus_file(&ws, &graph, &["@acme/web".to_string()]).unwrap();
        let admin_sub = ws.root.join("apps/admin/src/nested");
        std::fs::create_dir_all(&admin_sub).unwrap();
        let err = check_project_dir_within_focus(&admin_sub).unwrap_err();
        assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);
        assert!(err.to_string().contains("apps/admin"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn focus_file_operations_refuse_symlinked_lpm_directory() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        std::os::unix::fs::symlink(outside.path(), ws.root.join(".lpm")).unwrap();

        let write_err = write_focus_file(&ws, &graph, &["@acme/web".to_string()]).unwrap_err();
        assert!(
            write_err.to_string().contains("refusing"),
            "expected symlink refusal, got: {write_err}"
        );
        assert!(!outside.path().join("focus.json").exists());

        std::fs::write(outside.path().join("focus.json"), "{}").unwrap();
        assert!(read_focus_file(&ws.root).is_err());
        assert!(clear_focus_file(&ws.root).is_err());
        assert!(outside.path().join("focus.json").exists());
    }

    #[test]
    fn member_local_lpm_focus_file_does_not_shadow_workspace_root_focus() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        write_focus_file(&ws, &graph, &["@acme/web".to_string()]).unwrap();

        let admin_dir = ws.root.join("apps/admin");
        std::fs::create_dir_all(admin_dir.join(".lpm")).unwrap();
        std::fs::write(
            admin_dir.join(".lpm/focus.json"),
            r#"{"version":1,"filters":["@acme/admin"]}"#,
        )
        .unwrap();

        assert!(has_potential_focus_near(&admin_dir));
        let err = check_project_dir_within_focus(&admin_dir).unwrap_err();
        assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);
    }

    #[test]
    fn path_focus_gate_catches_parent_dirs_globs_and_symlinked_files_to_excluded_members() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, graph) = make_workspace(dir.path());
        write_focus_file(&ws, &graph, &["@acme/web".to_string()]).unwrap();

        let web_dir = ws.root.join("apps/web");
        let admin_file = ws.root.join("apps/admin/secret.ts");
        std::fs::write(&admin_file, "export const x = 1;\n").unwrap();

        // Parent directory covering an unfocused member fails closed.
        let err = check_paths_within_focus(&ws.root, &[PathBuf::from("apps")]).unwrap_err();
        assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);

        // Glob covering an unfocused member fails closed.
        let err =
            check_paths_within_focus(&ws.root, &[PathBuf::from("apps/*/src/**/*.ts")]).unwrap_err();
        assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);

        // Relative `..` path escaping from focused member into unfocused sibling fails closed.
        let err =
            check_paths_within_focus(&web_dir, &[PathBuf::from("../admin/secret.ts")]).unwrap_err();
        assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);

        // Focused target inside `apps/web` succeeds.
        assert!(check_paths_within_focus(&web_dir, &[PathBuf::from("src/index.ts")]).is_ok());

        // Symlinked file inside focused `apps/web` pointing to unfocused `apps/admin` fails closed.
        #[cfg(unix)]
        {
            let escape_link = web_dir.join("escape.ts");
            std::os::unix::fs::symlink(&admin_file, &escape_link).unwrap();
            let err =
                check_paths_within_focus(&web_dir, &[PathBuf::from("escape.ts")]).unwrap_err();
            assert_eq!(err.error_code(), FOCUS_EXCLUDES_TARGET_CODE);
        }
    }

    #[cfg(unix)]
    #[test]
    fn prune_refuses_to_follow_symlinked_member_directory_outside_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_nm = outside.path().join("node_modules");
        std::fs::create_dir_all(&outside_nm).unwrap();
        std::fs::write(outside_nm.join("sentinel.txt"), "keep").unwrap();

        let (ws, graph) = make_workspace(dir.path());
        let focus = resolve_focus_from_filters(
            &ws,
            &graph,
            FocusSource::File,
            vec!["@acme/web".to_string()],
        )
        .unwrap();

        let admin_dir = ws.root.join("apps/admin");
        std::fs::remove_dir_all(&admin_dir).unwrap();
        std::os::unix::fs::symlink(outside.path(), &admin_dir).unwrap();

        let err = prune_unfocused_node_modules(&ws, &focus).unwrap_err();
        assert!(err.to_string().contains("refusing to prune"), "{err}");
        assert!(outside_nm.join("sentinel.txt").exists());
    }
}
