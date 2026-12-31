//! `lpm workspace` subcommands — `context` and `focus`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_task::graph::WorkspaceGraph;

use crate::install_ui;

const MAX_WORKTREE_PROBE_THREADS: usize = 8;

#[derive(Debug, Clone, serde::Serialize)]
struct WorkspaceContextReport {
    success: bool,
    root: WorkspaceRootSummary,
    focus: crate::workspace_focus::WorkspaceFocusEnvelope,
    member_count: usize,
    members: Vec<WorkspaceMemberSummary>,
    root_tasks: Vec<String>,
    verify_command: &'static str,
    current_modified_packages: Vec<String>,
    sibling_worktrees: Vec<SiblingWorktreeSummary>,
    overlapping_packages: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct WorkspaceFocusReport {
    success: bool,
    action: &'static str,
    focus: crate::workspace_focus::WorkspaceFocusEnvelope,
    focused_members: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pruned_members: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env_override_active: Option<bool>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct WorkspaceRootSummary {
    name: String,
    workspace_kind: &'static str,
    has_lpm_toml: bool,
    has_lpm_json: bool,
    has_lockfile: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
struct WorkspaceMemberSummary {
    name: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    private: bool,
    entrypoints: Vec<String>,
    internal_dependencies: Vec<String>,
    internal_dependents: Vec<String>,
    scripts: Vec<String>,
    tasks: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct SiblingWorktreeSummary {
    path: String,
    branch: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    focused_filters: Vec<String>,
    modified_packages: Vec<String>,
    overlapping_packages: Vec<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PackageEntrypointFields {
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    main: Option<String>,
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    types: Option<String>,
    #[serde(default)]
    typings: Option<String>,
    #[serde(default)]
    exports: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
struct DiscoveredWorktree {
    path: PathBuf,
    head: Option<String>,
    branch: String,
    bare: bool,
    prunable: bool,
}

pub fn run_context(cwd: &Path, json_output: bool) -> Result<(), LpmError> {
    let report = match lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    {
        Some(workspace) => build_workspace_context(&workspace)?,
        None => {
            let project_dir = lpm_workspace::find_project_root(cwd).ok_or_else(|| {
                LpmError::Workspace(
                    "no workspace or package.json found. Run `lpm workspace context` inside a project or monorepo."
                        .to_string(),
                )
            })?;
            build_single_package_context(&project_dir)?
        }
    };

    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    print_human_context(&report);
    Ok(())
}

pub fn run_focus(
    cwd: &Path,
    filters: &[String],
    clear: bool,
    prune: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. `lpm workspace focus` requires a monorepo workspace."
                    .to_string(),
            )
        })?;
    let graph = WorkspaceGraph::from_workspace(&workspace);

    let (action, resolved, report_graph, pruned_members, env_override_active) = if clear {
        crate::workspace_focus::clear_focus_file(&workspace.root)?;
        let current = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
        let env_override =
            (current.source == crate::workspace_focus::FocusSource::Env).then_some(true);
        ("clear", current, graph, Vec::new(), env_override)
    } else if !filters.is_empty() {
        let written = crate::workspace_focus::write_focus_file(&workspace, &graph, filters)?;
        let effective = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
        let env_override =
            (effective.source == crate::workspace_focus::FocusSource::Env).then_some(true);
        if prune {
            let (fresh_graph, fresh_focus, pruned) =
                prune_with_install_lock(&workspace.root, Some(&written.filters))?;
            let post_env_override =
                (fresh_focus.source == crate::workspace_focus::FocusSource::Env).then_some(true);
            ("set", fresh_focus, fresh_graph, pruned, post_env_override)
        } else {
            let shown = if env_override.is_some() {
                effective
            } else {
                written
            };
            ("set", shown, graph, Vec::new(), env_override)
        }
    } else if prune {
        let (fresh_graph, fresh_focus, pruned) = prune_with_install_lock(&workspace.root, None)?;
        let env_override =
            (fresh_focus.source == crate::workspace_focus::FocusSource::Env).then_some(true);
        ("prune", fresh_focus, fresh_graph, pruned, env_override)
    } else {
        let current = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
        let env_override =
            (current.source == crate::workspace_focus::FocusSource::Env).then_some(true);
        ("show", current, graph, Vec::new(), env_override)
    };

    let report = WorkspaceFocusReport {
        success: true,
        action,
        focus: resolved.to_envelope(),
        focused_members: resolved.focused_member_names(&report_graph),
        pruned_members,
        env_override_active,
    };

    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    print_human_focus(&report, prune);
    Ok(())
}

fn prune_with_install_lock(
    workspace_root: &Path,
    written_filters: Option<&[String]>,
) -> Result<
    (
        WorkspaceGraph,
        crate::workspace_focus::ResolvedWorkspaceFocus,
        Vec<String>,
    ),
    LpmError,
> {
    let canonical_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let project_directory =
        cap_std::fs::Dir::open_ambient_dir(&canonical_root, cap_std::ambient_authority())
            .map_err(LpmError::Io)?;
    let lock_directory =
        lpm_common::ProjectLockDirectory::open_or_create(&project_directory, &canonical_root)?;
    lpm_common::with_project_exclusive_lock(
        lock_directory,
        lpm_common::ProjectLockKind::Install,
        || {
            // Re-discover workspace and resolve focus AFTER acquiring the
            // install lock so concurrent installs cannot publish new links
            // that a stale pre-lock closure would prune.
            let fresh_workspace = lpm_workspace::discover_workspace(&canonical_root)
                .map_err(|err| LpmError::Workspace(err.to_string()))?
                .ok_or_else(|| LpmError::Workspace("no workspace found".into()))?;
            if !lpm_workspace::is_same_directory(&fresh_workspace.root, &canonical_root) {
                return Err(LpmError::Workspace(format!(
                    "workspace root changed while acquiring install lock (expected {}, found {})",
                    canonical_root.display(),
                    fresh_workspace.root.display()
                )));
            }
            let fresh_graph = WorkspaceGraph::from_workspace(&fresh_workspace);
            let fresh_focus =
                crate::workspace_focus::resolve_workspace_focus(&fresh_workspace, &fresh_graph)?;
            // When explicit filters were just persisted to `.lpm/focus.json`
            // while `LPM_FOCUS` is overriding it in the environment, keep the
            // union of the newly written focus closure and the active
            // `LPM_FOCUS` closure so pruning never deletes the member the user
            // just asked to focus.
            let prune_scope = if let Some(filters) = written_filters
                && fresh_focus.source == crate::workspace_focus::FocusSource::Env
            {
                let written_focus = crate::workspace_focus::resolve_focus_from_filters(
                    &fresh_workspace,
                    &fresh_graph,
                    crate::workspace_focus::FocusSource::File,
                    filters.to_vec(),
                )?;
                let mut combined = fresh_focus.clone();
                combined.member_indices.extend(written_focus.member_indices);
                combined
            } else {
                fresh_focus.clone()
            };
            let pruned = crate::workspace_focus::prune_unfocused_node_modules(
                &fresh_workspace,
                &prune_scope,
            )?;
            Ok((fresh_graph, fresh_focus, pruned))
        },
    )
}

fn print_human_focus(report: &WorkspaceFocusReport, prune: bool) {
    if !report.focus.active {
        println!(
            "{} inactive (all {} workspace members in scope)",
            install_ui::section("Workspace focus"),
            report.focus.workspace_member_count
        );
        return;
    }
    let source = match report.focus.source {
        crate::workspace_focus::FocusSource::Env => "LPM_FOCUS",
        crate::workspace_focus::FocusSource::File => ".lpm/focus.json",
        crate::workspace_focus::FocusSource::None => "none",
    };
    println!(
        "{} active via {} ({}/{} members)",
        install_ui::section("Workspace focus"),
        install_ui::cyan(source),
        report.focus.member_count,
        report.focus.workspace_member_count
    );
    println!(
        "  {} {}",
        install_ui::dim("filters:"),
        report
            .focus
            .filters
            .iter()
            .map(|f| sanitize_terminal_inline(f).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "  {} {}",
        install_ui::dim("members:"),
        report
            .focused_members
            .iter()
            .map(|m| sanitize_terminal_inline(m).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !report.focus.unchecked_dependents.is_empty() {
        println!(
            "  {} {}",
            install_ui::dim("unchecked dependents:"),
            report
                .focus
                .unchecked_dependents
                .iter()
                .map(|m| sanitize_terminal_inline(m).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !report.pruned_members.is_empty() {
        println!(
            "  {} {}",
            install_ui::dim("pruned node_modules:"),
            report
                .pruned_members
                .iter()
                .map(|m| sanitize_terminal_inline(m).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if report.env_override_active == Some(true) {
        install_ui::warn(format_env_override_warning(report.action, prune));
    }
}

fn format_env_override_warning(action: &str, prune: bool) -> &'static str {
    if action == "set" && prune {
        "LPM_FOCUS environment variable is currently overriding .lpm/focus.json (kept both closures during --prune; unset LPM_FOCUS to use .lpm/focus.json)"
    } else if action == "set" {
        "LPM_FOCUS environment variable is currently overriding .lpm/focus.json (unset LPM_FOCUS to use .lpm/focus.json)"
    } else {
        "LPM_FOCUS environment variable is currently overriding .lpm/focus.json"
    }
}

fn build_single_package_context(project_dir: &Path) -> Result<WorkspaceContextReport, LpmError> {
    let pkg_path = project_dir.join("package.json");
    let pkg = lpm_workspace::read_package_json(&pkg_path).map_err(|error| {
        LpmError::PackageJson(format!("failed to read {}: {error}", pkg_path.display()))
    })?;
    let lpm_json =
        lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(project_dir, |error| {
            LpmError::Task(format!("failed to read lpm.json: {error}"))
        })?;

    let mut scripts: Vec<String> = pkg.scripts.keys().cloned().collect();
    scripts.sort();

    let mut tasks: Vec<String> = lpm_json
        .as_ref()
        .map(|cfg| cfg.tasks.keys().cloned().collect())
        .unwrap_or_default();
    tasks.sort();

    let name = pkg.name.clone().unwrap_or_else(|| "project".to_string());
    let (private, entrypoints) = read_package_metadata(project_dir, pkg.bin.as_ref());

    let member_rel_paths = vec![(".".to_string(), name.clone())];
    let (current_modified_packages, sibling_worktrees, overlapping_packages) =
        inspect_worktree_overlaps(project_dir, &member_rel_paths);

    let root = WorkspaceRootSummary {
        name: name.clone(),
        workspace_kind: "single-package",
        has_lpm_toml: project_dir.join("lpm.toml").is_file(),
        has_lpm_json: project_dir.join("lpm.json").is_file(),
        has_lockfile: project_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file(),
    };

    let member = WorkspaceMemberSummary {
        name,
        path: ".".to_string(),
        version: pkg.version,
        private,
        entrypoints,
        internal_dependencies: Vec::new(),
        internal_dependents: Vec::new(),
        scripts,
        tasks: tasks.clone(),
    };

    Ok(WorkspaceContextReport {
        success: true,
        root,
        focus: crate::workspace_focus::WorkspaceFocusEnvelope {
            active: false,
            source: crate::workspace_focus::FocusSource::None,
            filters: Vec::new(),
            member_count: 1,
            workspace_member_count: 1,
            unchecked_dependents: Vec::new(),
        },
        member_count: 1,
        members: vec![member],
        root_tasks: tasks,
        verify_command: "lpm verify --json",
        current_modified_packages,
        sibling_worktrees,
        overlapping_packages,
    })
}

fn build_workspace_context(
    workspace: &lpm_workspace::Workspace,
) -> Result<WorkspaceContextReport, LpmError> {
    let graph = WorkspaceGraph::from_workspace(workspace);
    let root_lpm_json =
        lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(&workspace.root, |error| {
            LpmError::Task(format!("failed to read root lpm.json: {error}"))
        })?;
    let mut root_tasks: Vec<String> = root_lpm_json
        .as_ref()
        .map(|cfg| cfg.tasks.keys().cloned().collect())
        .unwrap_or_default();
    root_tasks.sort();

    let mut member_rel_paths: Vec<(String, String)> = Vec::with_capacity(workspace.members.len());
    let mut members = Vec::with_capacity(workspace.members.len());

    for (idx, member) in workspace.members.iter().enumerate() {
        let rel_path = relative_posix_path(&workspace.root, &member.path);
        let member_name = graph.members[idx].name.clone();
        member_rel_paths.push((rel_path.clone(), member_name.clone()));

        let mut internal_dependencies: Vec<String> = graph.edges[idx]
            .iter()
            .filter_map(|&dep_idx| graph.members.get(dep_idx).map(|m| m.name.clone()))
            .collect();
        internal_dependencies.sort();
        internal_dependencies.dedup();

        let mut internal_dependents: Vec<String> = graph.reverse_edges[idx]
            .iter()
            .filter_map(|&rev_idx| graph.members.get(rev_idx).map(|m| m.name.clone()))
            .collect();
        internal_dependents.sort();
        internal_dependents.dedup();

        let mut scripts: Vec<String> = member.package.scripts.keys().cloned().collect();
        scripts.sort();

        let member_lpm_json =
            lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(&member.path, |err| {
                LpmError::Task(format!(
                    "failed to read {}: {err}",
                    member.path.join("lpm.json").display()
                ))
            })?;
        let effective_lpm_json = match root_lpm_json.as_ref() {
            Some(root_cfg) if !lpm_workspace::is_same_directory(&workspace.root, &member.path) => {
                lpm_runner::lpm_json::inherit_workspace_root_tasks(
                    &workspace.root,
                    root_cfg,
                    member_lpm_json,
                    &member.package.scripts,
                )
            }
            _ => member_lpm_json,
        };
        let mut tasks: Vec<String> = effective_lpm_json
            .as_ref()
            .map(|cfg| cfg.tasks.keys().cloned().collect())
            .unwrap_or_default();
        tasks.sort();

        let (private, entrypoints) =
            read_package_metadata(&member.path, member.package.bin.as_ref());

        members.push(WorkspaceMemberSummary {
            name: member_name,
            path: rel_path,
            version: member.package.version.clone(),
            private,
            entrypoints,
            internal_dependencies,
            internal_dependents,
            scripts,
            tasks,
        });
    }

    members.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.name.cmp(&b.name)));

    let (current_modified_packages, sibling_worktrees, overlapping_packages) =
        inspect_worktree_overlaps(&workspace.root, &member_rel_paths);

    let workspace_kind =
        if lpm_workspace::pnpm_workspace_has_packages(&workspace.root).unwrap_or(false) {
            "pnpm-workspace.yaml"
        } else {
            "package.json"
        };

    let root = WorkspaceRootSummary {
        name: workspace
            .root_package
            .name
            .clone()
            .unwrap_or_else(|| "workspace".to_string()),
        workspace_kind,
        has_lpm_toml: workspace.root.join("lpm.toml").is_file(),
        has_lpm_json: workspace.root.join("lpm.json").is_file(),
        has_lockfile: workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file(),
    };

    let focus = crate::workspace_focus::resolve_workspace_focus(workspace, &graph)?;

    Ok(WorkspaceContextReport {
        success: true,
        root,
        focus: focus.to_envelope(),
        member_count: members.len(),
        members,
        root_tasks,
        verify_command: "lpm verify --affected --json",
        current_modified_packages,
        sibling_worktrees,
        overlapping_packages,
    })
}

fn read_package_metadata(
    member_dir: &Path,
    bin: Option<&lpm_workspace::BinConfig>,
) -> (bool, Vec<String>) {
    let mut entrypoints = BTreeSet::new();
    let private = match lpm_common::read_text_file_capped(
        &member_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| {
        serde_json::from_str::<PackageEntrypointFields>(lpm_common::strip_utf8_bom_str(&raw)).ok()
    }) {
        Some(fields) => {
            for candidate in [fields.main, fields.module, fields.types, fields.typings] {
                if let Some(val) = candidate
                    && !val.trim().is_empty()
                {
                    entrypoints.insert(val);
                }
            }
            if let Some(exports) = &fields.exports {
                collect_exports_entrypoints(exports, &mut entrypoints);
            }
            fields.private.unwrap_or(false)
        }
        None => false,
    };

    if let Some(bin) = bin {
        match bin {
            lpm_workspace::BinConfig::Single(path) if !path.trim().is_empty() => {
                entrypoints.insert(format!("bin:{path}"));
            }
            lpm_workspace::BinConfig::Map(map) => {
                for key in map.keys() {
                    if !key.trim().is_empty() {
                        entrypoints.insert(format!("bin:{key}"));
                    }
                }
            }
            lpm_workspace::BinConfig::Single(_) => {}
        }
    }

    (private, entrypoints.into_iter().collect())
}

fn collect_exports_entrypoints(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::String(s) if !s.trim().is_empty() => {
            out.insert(s.clone());
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_exports_entrypoints(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            let mut found_subpath = false;
            for key in map.keys() {
                if key.starts_with('.') {
                    out.insert(format!("exports:{key}"));
                    found_subpath = true;
                }
            }
            if !found_subpath && !map.is_empty() {
                out.insert("exports:.".to_string());
            }
        }
        _ => {}
    }
}

fn relative_posix_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut parts = Vec::new();
    for comp in rel.components() {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn normalize_worktree_path(path: &Path) -> PathBuf {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let text = canon.to_string_lossy();
    if let Some(plain) = lpm_common::paths::plain_drive_path(&text) {
        PathBuf::from(plain)
    } else {
        canon
    }
}

struct MemberPathIndex<'a> {
    by_rel_path: HashMap<&'a str, Vec<&'a str>>,
    sorted_entries: Vec<(&'a str, &'a str)>,
    root_members: Vec<&'a str>,
}

fn cmp_with_trailing_slash(candidate: &str, dir: &str) -> std::cmp::Ordering {
    let cand_bytes = candidate.as_bytes();
    let dir_bytes = dir.as_bytes();
    let common = cand_bytes.len().min(dir_bytes.len());
    match cand_bytes[..common].cmp(&dir_bytes[..common]) {
        std::cmp::Ordering::Equal => {
            if cand_bytes.len() <= dir_bytes.len() {
                std::cmp::Ordering::Less
            } else {
                cand_bytes[dir_bytes.len()].cmp(&b'/')
            }
        }
        other => other,
    }
}

impl<'a> MemberPathIndex<'a> {
    fn new(entries: &'a [(String, String)]) -> Self {
        let mut by_rel_path: HashMap<&'a str, Vec<&'a str>> = HashMap::with_capacity(entries.len());
        let mut sorted_entries: Vec<(&'a str, &'a str)> = Vec::with_capacity(entries.len());
        let mut root_members = Vec::new();
        for (rel_path, name) in entries {
            sorted_entries.push((rel_path.as_str(), name.as_str()));
            if rel_path == "." {
                root_members.push(name.as_str());
            } else {
                by_rel_path
                    .entry(rel_path.as_str())
                    .or_default()
                    .push(name.as_str());
            }
        }
        sorted_entries.sort_unstable();
        Self {
            by_rel_path,
            sorted_entries,
            root_members,
        }
    }

    fn record_path(
        &self,
        raw_repo_path: &str,
        ws_prefix: Option<&str>,
        out: &mut BTreeSet<String>,
    ) {
        let normalized: std::borrow::Cow<'_, str> = if raw_repo_path.contains('\\') {
            std::borrow::Cow::Owned(raw_repo_path.replace('\\', "/"))
        } else {
            std::borrow::Cow::Borrowed(raw_repo_path)
        };
        let is_dir_entry = normalized.ends_with('/');
        let trimmed = normalized.trim_end_matches('/');
        if trimmed.is_empty() {
            return;
        }
        let rel_to_ws = match ws_prefix {
            Some(prefix) => {
                if trimmed == prefix {
                    ""
                } else if is_dir_entry
                    && prefix
                        .strip_prefix(trimmed)
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    // Collapsed untracked ancestor directory (e.g. `?? nested/`
                    // when workspace lives at `nested/project`) covers the whole workspace.
                    ""
                } else if let Some(rest) = trimmed
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                {
                    rest
                } else {
                    return;
                }
            }
            None => trimmed,
        };

        // Untracked directory entries from `git status -unormal` end with `/`.
        // If the directory is an ancestor of one or more workspace members,
        // mark all members nested inside it as modified in O(log M + k).
        if is_dir_entry {
            if rel_to_ws.is_empty() {
                for &(_, name) in &self.sorted_entries {
                    out.insert(name.to_string());
                }
                return;
            }
            let mut matched_nested = false;
            if let Some(exact_names) = self.by_rel_path.get(rel_to_ws) {
                for &name in exact_names {
                    out.insert(name.to_string());
                }
                matched_nested = true;
            }
            let start = self
                .sorted_entries
                .partition_point(|(path, _)| cmp_with_trailing_slash(path, rel_to_ws).is_lt());
            for &(member_path, member_name) in &self.sorted_entries[start..] {
                if cmp_with_trailing_slash(member_path, rel_to_ws).is_eq() {
                    out.insert(member_name.to_string());
                    matched_nested = true;
                } else {
                    break;
                }
            }
            if matched_nested {
                return;
            }
        }

        if !rel_to_ws.is_empty() {
            let mut candidate = rel_to_ws;
            loop {
                if let Some(names) = self.by_rel_path.get(candidate) {
                    for name in names {
                        out.insert((*name).to_string());
                    }
                    return;
                }
                match candidate.rsplit_once('/') {
                    Some((parent, _)) => candidate = parent,
                    None => break,
                }
            }
        }

        for root_name in &self.root_members {
            out.insert((*root_name).to_string());
        }
    }
}

/// Zero-daemon cross-worktree overlap radar.
///
/// Discovers sibling git worktrees via `git --no-optional-locks worktree list --porcelain -z`
/// and compares uncommitted + branch-committed workspace package modifications in bounded
/// parallel without acquiring optional git locks or running any daemon.
fn inspect_worktree_overlaps(
    workspace_root: &Path,
    member_rel_paths: &[(String, String)],
) -> (Vec<String>, Vec<SiblingWorktreeSummary>, Vec<String>) {
    let Some(current_toplevel_raw) = git_stdout(workspace_root, &["rev-parse", "--show-toplevel"])
    else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let current_toplevel = normalize_worktree_path(Path::new(&current_toplevel_raw));
    let canon_ws = normalize_worktree_path(workspace_root);
    let ws_prefix_in_repo = canon_ws
        .strip_prefix(&current_toplevel)
        .ok()
        .map(|rel| relative_posix_path(Path::new(""), rel))
        .filter(|prefix| prefix != ".");

    let index = MemberPathIndex::new(member_rel_paths);
    let discovered = list_git_worktrees(workspace_root);

    let mut current_head: Option<String> = None;
    let mut sibling_entries: Vec<DiscoveredWorktree> = Vec::new();
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    seen_paths.insert(current_toplevel.clone());

    for wt in discovered {
        if wt.bare || wt.prunable || !wt.path.is_dir() {
            continue;
        }
        let norm = normalize_worktree_path(&wt.path);
        if norm == current_toplevel {
            current_head = wt.head;
            continue;
        }
        if seen_paths.insert(norm.clone()) {
            sibling_entries.push(DiscoveredWorktree { path: norm, ..wt });
        }
    }
    sibling_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let current_uncommitted =
        uncommitted_packages_in_worktree(&current_toplevel, ws_prefix_in_repo.as_deref(), &index);

    if sibling_entries.is_empty() {
        return (
            current_uncommitted.into_iter().collect(),
            Vec::new(),
            Vec::new(),
        );
    }

    let worker_count = sibling_entries.len().clamp(1, MAX_WORKTREE_PROBE_THREADS);
    let next_idx = AtomicUsize::new(0);
    let mut results: Vec<Option<(SiblingWorktreeSummary, BTreeSet<String>)>> =
        vec![None; sibling_entries.len()];
    let results_mutex = std::sync::Mutex::new(&mut results);
    let current_diff_cache: std::sync::Mutex<HashMap<String, std::sync::Arc<BTreeSet<String>>>> =
        std::sync::Mutex::new(HashMap::new());

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= sibling_entries.len() {
                        break;
                    }
                    let wt = &sibling_entries[idx];
                    let mut sibling_modified = uncommitted_packages_in_worktree(
                        &wt.path,
                        ws_prefix_in_repo.as_deref(),
                        &index,
                    );
                    let mut current_effective = current_uncommitted.clone();

                    if let (Some(cur_head), Some(sib_head)) = (&current_head, &wt.head)
                        && cur_head != sib_head
                        && let Some(merge_base) =
                            git_stdout(&current_toplevel, &["merge-base", cur_head, sib_head])
                    {
                        if merge_base != *sib_head {
                            record_git_diff_packages(
                                &current_toplevel,
                                &merge_base,
                                sib_head,
                                ws_prefix_in_repo.as_deref(),
                                &index,
                                &mut sibling_modified,
                            );
                        }
                        if merge_base != *cur_head {
                            let cached_cur_diff = current_diff_cache
                                .lock()
                                .ok()
                                .and_then(|cache| cache.get(&merge_base).cloned());
                            let cur_diff = match cached_cur_diff {
                                Some(cached) => cached,
                                None => {
                                    let mut computed = BTreeSet::new();
                                    record_git_diff_packages(
                                        &current_toplevel,
                                        &merge_base,
                                        cur_head,
                                        ws_prefix_in_repo.as_deref(),
                                        &index,
                                        &mut computed,
                                    );
                                    let arc = std::sync::Arc::new(computed);
                                    if let Ok(mut cache) = current_diff_cache.lock() {
                                        cache.insert(
                                            merge_base.clone(),
                                            std::sync::Arc::clone(&arc),
                                        );
                                    }
                                    arc
                                }
                            };
                            current_effective.extend(cur_diff.iter().cloned());
                        }
                    }

                    let overlap: Vec<String> = sibling_modified
                        .intersection(&current_effective)
                        .cloned()
                        .collect();
                    let sibling_ws_root = match ws_prefix_in_repo.as_deref() {
                        Some(prefix) => wt.path.join(prefix),
                        None => wt.path.clone(),
                    };
                    let focused_filters =
                        crate::workspace_focus::read_sibling_focus_filters_best_effort(
                            &sibling_ws_root,
                        );
                    let summary = SiblingWorktreeSummary {
                        path: wt.path.display().to_string(),
                        branch: wt.branch.clone(),
                        focused_filters,
                        modified_packages: sibling_modified.into_iter().collect(),
                        overlapping_packages: overlap,
                    };
                    if let Ok(mut guard) = results_mutex.lock() {
                        guard[idx] = Some((summary, current_effective));
                    }
                }
            });
        }
    });

    let mut current_modified_all = current_uncommitted;
    let mut siblings = Vec::with_capacity(sibling_entries.len());
    let mut all_overlaps = BTreeSet::new();

    for entry in results.into_iter().flatten() {
        let (summary, current_effective) = entry;
        current_modified_all.extend(current_effective);
        for pkg in &summary.overlapping_packages {
            all_overlaps.insert(pkg.clone());
        }
        siblings.push(summary);
    }

    (
        current_modified_all.into_iter().collect(),
        siblings,
        all_overlaps.into_iter().collect(),
    )
}

fn parse_porcelain_worktrees<'a>(
    tokens: impl Iterator<Item = &'a [u8]>,
) -> Vec<DiscoveredWorktree> {
    let mut out = Vec::new();
    let mut current: Option<DiscoveredWorktree> = None;

    for raw_token in tokens {
        let token = raw_token.strip_suffix(b"\r").unwrap_or(raw_token);
        if token.is_empty() {
            if let Some(entry) = current.take() {
                out.push(entry);
            }
            continue;
        }
        if let Some(rest) = token.strip_prefix(b"worktree ") {
            if let Some(entry) = current.take() {
                out.push(entry);
            }
            let path = decode_git_path_buf(rest);
            current = Some(DiscoveredWorktree {
                path,
                head: None,
                branch: "detached".to_string(),
                bare: false,
                prunable: false,
            });
        } else if let Some(entry) = current.as_mut() {
            if let Some(rest) = token.strip_prefix(b"HEAD ") {
                let sha = String::from_utf8_lossy(rest).trim().to_string();
                if !sha.is_empty() {
                    entry.head = Some(sha);
                }
            } else if let Some(rest) = token.strip_prefix(b"branch ") {
                let raw_ref = String::from_utf8_lossy(rest).trim().to_string();
                entry.branch = raw_ref
                    .strip_prefix("refs/heads/")
                    .unwrap_or(&raw_ref)
                    .to_string();
            } else if token == b"detached" {
                entry.branch = "detached".to_string();
            } else if token == b"bare" {
                entry.bare = true;
            } else if token == b"prunable" || token.starts_with(b"prunable ") {
                entry.prunable = true;
            }
        }
    }
    if let Some(entry) = current.take() {
        out.push(entry);
    }
    out
}

fn list_git_worktrees(dir: &Path) -> Vec<DiscoveredWorktree> {
    if let Some(bytes) = git_stdout_bytes(dir, &["worktree", "list", "--porcelain", "-z"]) {
        return parse_porcelain_worktrees(bytes.split(|&b| b == 0));
    }
    // Git < 2.36 does not support `worktree list --porcelain -z`; fall back to newline porcelain.
    let Some(bytes) = git_stdout_bytes(dir, &["worktree", "list", "--porcelain"]) else {
        return Vec::new();
    };
    parse_porcelain_worktrees(bytes.split(|&b| b == b'\n'))
}

fn uncommitted_packages_in_worktree(
    repo_root: &Path,
    ws_prefix_in_repo: Option<&str>,
    index: &MemberPathIndex<'_>,
) -> BTreeSet<String> {
    let Some(bytes) = git_stdout_bytes(repo_root, &["status", "--porcelain=v1", "-z", "-unormal"])
    else {
        return BTreeSet::new();
    };
    let mut modified = BTreeSet::new();
    let mut tokens = bytes.split(|&b| b == 0);
    while let Some(entry) = tokens.next() {
        if entry.len() < 4 || entry[2] != b' ' {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let dst = String::from_utf8_lossy(&entry[3..]);
        index.record_path(&dst, ws_prefix_in_repo, &mut modified);
        if (matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C'))
            && let Some(src_bytes) = tokens.next()
        {
            let src = String::from_utf8_lossy(src_bytes);
            index.record_path(&src, ws_prefix_in_repo, &mut modified);
        }
    }
    modified
}

fn record_git_diff_packages(
    repo_root: &Path,
    base: &str,
    tip: &str,
    ws_prefix_in_repo: Option<&str>,
    index: &MemberPathIndex<'_>,
    out: &mut BTreeSet<String>,
) {
    let literal_prefix = ws_prefix_in_repo.map(|prefix| format!(":(literal){prefix}"));
    let mut args = vec!["diff", "--name-only", "--no-renames", "-z", base, tip];
    if let Some(prefix) = literal_prefix.as_deref() {
        args.push("--");
        args.push(prefix);
    }
    let Some(bytes) = git_stdout_bytes(repo_root, &args) else {
        return;
    };
    for token in bytes.split(|&b| b == 0) {
        if token.is_empty() {
            continue;
        }
        let path = String::from_utf8_lossy(token);
        index.record_path(&path, ws_prefix_in_repo, out);
    }
}

#[cfg(unix)]
fn decode_git_path_buf(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn decode_git_path_buf(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("--no-optional-locks")
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    cmd
}

fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let bytes = git_stdout_bytes(dir, args)?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn git_stdout_bytes(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = git_command(dir).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

fn print_human_context(report: &WorkspaceContextReport) {
    println!(
        "{} ({}, {} packages)",
        install_ui::section(&sanitize_terminal_inline(&report.root.name)),
        report.root.workspace_kind,
        report.member_count
    );
    if !report.root_tasks.is_empty() {
        let tasks: Vec<String> = report
            .root_tasks
            .iter()
            .map(|t| sanitize_terminal_inline(t).into_owned())
            .collect();
        println!("  {} {}", install_ui::dim("root tasks:"), tasks.join(", "));
    }
    println!(
        "  {} {}",
        install_ui::dim("verify:"),
        install_ui::cyan(report.verify_command)
    );
    println!();

    let mut table = install_ui::Table::new();
    for member in &report.members {
        let deps = if member.internal_dependencies.is_empty() {
            "-".to_string()
        } else {
            member
                .internal_dependencies
                .iter()
                .map(|d| sanitize_terminal_inline(d))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let scripts = if member.scripts.is_empty() {
            "-".to_string()
        } else {
            member
                .scripts
                .iter()
                .map(|s| sanitize_terminal_inline(s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        table.row([
            install_ui::cyan(&sanitize_terminal_inline(&member.name)),
            install_ui::dim(&sanitize_terminal_inline(&member.path)),
            install_ui::dim(&format!("deps: {deps}")),
            install_ui::dim(&format!("scripts: {scripts}")),
        ]);
    }
    table.print_stdout();

    if !report.sibling_worktrees.is_empty() {
        println!();
        println!(
            "{} ({})",
            install_ui::section("Sibling worktrees"),
            report.sibling_worktrees.len()
        );
        for sibling in &report.sibling_worktrees {
            let modified_sanitized: Vec<String> = sibling
                .modified_packages
                .iter()
                .map(|p| sanitize_terminal_inline(p).into_owned())
                .collect();
            let overlap_sanitized: Vec<String> = sibling
                .overlapping_packages
                .iter()
                .map(|p| sanitize_terminal_inline(p).into_owned())
                .collect();
            let status = if overlap_sanitized.is_empty() {
                if modified_sanitized.is_empty() {
                    "clean".to_string()
                } else {
                    format!("editing {}", modified_sanitized.join(", "))
                }
            } else {
                format!(
                    "OVERLAP on {} (editing {})",
                    overlap_sanitized.join(", "),
                    modified_sanitized.join(", ")
                )
            };
            println!(
                "  {} [{}] — {}",
                install_ui::cyan(&sanitize_terminal_inline(&sibling.branch)),
                install_ui::dim(&sanitize_terminal_inline(&sibling.path)),
                status
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_env_override_warning;

    #[test]
    fn env_override_warning_mentions_prune_only_when_prune_was_requested() {
        let with_prune = format_env_override_warning("set", true);
        assert!(with_prune.contains("--prune"));
        assert!(with_prune.contains("unset LPM_FOCUS"));

        let without_prune = format_env_override_warning("set", false);
        assert!(
            !without_prune.contains("--prune"),
            "set without --prune must not claim closures were kept during --prune: {without_prune}"
        );
        assert!(without_prune.contains("unset LPM_FOCUS"));

        let show = format_env_override_warning("show", false);
        assert!(!show.contains("--prune"));
    }
}
