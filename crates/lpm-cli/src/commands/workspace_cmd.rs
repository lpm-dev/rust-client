//! `lpm workspace` subcommands — currently `lpm workspace context`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use lpm_common::LpmError;
use lpm_task::graph::WorkspaceGraph;

use crate::install_ui;

#[derive(Debug, Clone, serde::Serialize)]
struct WorkspaceContextReport {
    success: bool,
    root: WorkspaceRootSummary,
    member_count: usize,
    members: Vec<WorkspaceMemberSummary>,
    root_tasks: Vec<String>,
    verify_command: &'static str,
    current_modified_packages: Vec<String>,
    sibling_worktrees: Vec<SiblingWorktreeSummary>,
    overlapping_packages: Vec<String>,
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
    modified_packages: Vec<String>,
    overlapping_packages: Vec<String>,
}

pub fn run_context(cwd: &Path, json_output: bool) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. `lpm workspace context` requires a monorepo".to_string(),
            )
        })?;

    let report = build_workspace_context(&workspace)?;
    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    print_human_context(&report);
    Ok(())
}

fn build_workspace_context(
    workspace: &lpm_workspace::Workspace,
) -> Result<WorkspaceContextReport, LpmError> {
    let graph = WorkspaceGraph::from_workspace(workspace);
    let root_lpm_json = lpm_runner::lpm_json::read_lpm_json(&workspace.root)
        .map_err(|error| LpmError::Task(format!("failed to read root lpm.json: {error}")))?;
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

        let member_lpm_json = lpm_runner::lpm_json::read_lpm_json(&member.path).unwrap_or_default();
        let effective_lpm_json = match root_lpm_json.as_ref() {
            Some(root_cfg) => lpm_runner::lpm_json::inherit_workspace_root_tasks(
                &workspace.root,
                root_cfg,
                member_lpm_json,
                &member.package.scripts,
            ),
            None => member_lpm_json,
        };
        let mut tasks: Vec<String> = effective_lpm_json
            .as_ref()
            .map(|cfg| cfg.tasks.keys().cloned().collect())
            .unwrap_or_default();
        tasks.sort();

        let (private, entrypoints) = read_package_metadata(&member.path);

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
    // Longest relative paths first so nested workspace members match before ancestors.
    member_rel_paths.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

    let (current_modified_packages, sibling_worktrees, overlapping_packages) =
        inspect_worktree_overlaps(&workspace.root, &member_rel_paths);

    let root = WorkspaceRootSummary {
        name: workspace
            .root_package
            .name
            .clone()
            .unwrap_or_else(|| "workspace".to_string()),
        workspace_kind: if workspace.root.join("pnpm-workspace.yaml").is_file() {
            "pnpm-workspace.yaml"
        } else {
            "package.json"
        },
        has_lpm_toml: workspace.root.join("lpm.toml").is_file(),
        has_lpm_json: workspace.root.join("lpm.json").is_file(),
        has_lockfile: workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file(),
    };

    Ok(WorkspaceContextReport {
        success: true,
        root,
        member_count: members.len(),
        members,
        root_tasks,
        verify_command: "lpm verify --affected --json",
        current_modified_packages,
        sibling_worktrees,
        overlapping_packages,
    })
}

fn read_package_metadata(member_dir: &Path) -> (bool, Vec<String>) {
    let Ok(raw) = lpm_common::read_text_file_capped(
        &member_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return (false, Vec::new());
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    else {
        return (false, Vec::new());
    };
    let private = json
        .get("private")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut entrypoints = BTreeSet::new();
    for field in ["main", "module", "types", "typings"] {
        if let Some(val) = json.get(field).and_then(serde_json::Value::as_str)
            && !val.trim().is_empty()
        {
            entrypoints.insert(val.to_string());
        }
    }
    if let Some(exports) = json.get("exports") {
        match exports {
            serde_json::Value::String(s) if !s.trim().is_empty() => {
                entrypoints.insert(s.clone());
            }
            serde_json::Value::Object(map) => {
                for key in map.keys() {
                    if key.starts_with('.') {
                        entrypoints.insert(format!("exports:{key}"));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(bin) = json.get("bin") {
        match bin {
            serde_json::Value::String(s) if !s.trim().is_empty() => {
                entrypoints.insert(format!("bin:{s}"));
            }
            serde_json::Value::Object(map) => {
                for key in map.keys() {
                    entrypoints.insert(format!("bin:{key}"));
                }
            }
            _ => {}
        }
    }
    (private, entrypoints.into_iter().collect())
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

/// Zero-daemon cross-worktree overlap radar.
///
/// Discovers sibling git worktrees directly from `<git-common-dir>/worktrees/*/gitdir`
/// (plus the primary checkout when running inside a linked worktree) and compares
/// modified workspace packages without any background daemon or network calls.
fn inspect_worktree_overlaps(
    workspace_root: &Path,
    member_rel_paths: &[(String, String)],
) -> (Vec<String>, Vec<SiblingWorktreeSummary>, Vec<String>) {
    let Some(current_toplevel) = git_stdout(workspace_root, &["rev-parse", "--show-toplevel"])
        .map(PathBuf::from)
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
    else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let Some(common_dir_raw) = git_stdout(workspace_root, &["rev-parse", "--git-common-dir"])
    else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let common_dir = {
        let p = PathBuf::from(&common_dir_raw);
        let abs = if p.is_absolute() {
            p
        } else {
            workspace_root.join(p)
        };
        abs.canonicalize().unwrap_or(abs)
    };

    let ws_prefix_in_repo = workspace_root
        .canonicalize()
        .ok()
        .and_then(|canon_ws| {
            canon_ws
                .strip_prefix(&current_toplevel)
                .ok()
                .map(|rel| relative_posix_path(Path::new(""), rel))
        })
        .filter(|prefix| prefix != ".");

    let current_modified_set = modified_packages_in_worktree(
        &current_toplevel,
        ws_prefix_in_repo.as_deref(),
        member_rel_paths,
    );

    let mut candidate_roots: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    // Main worktree sits directly above `.git` common dir (for non-bare repos).
    if let Some(main_root) = common_dir.parent()
        && main_root.join(".git").exists()
    {
        let canon = main_root
            .canonicalize()
            .unwrap_or_else(|_| main_root.to_path_buf());
        if canon != current_toplevel {
            candidate_roots.insert(canon.clone(), canon);
        }
    }

    // Linked worktrees recorded under `<git-common-dir>/worktrees/*/gitdir`.
    let worktrees_dir = common_dir.join("worktrees");
    if let Ok(entries) = std::fs::read_dir(&worktrees_dir) {
        for entry in entries.flatten() {
            let gitdir_file = entry.path().join("gitdir");
            let Ok(content) = std::fs::read_to_string(&gitdir_file) else {
                continue;
            };
            let trimmed = content.trim();
            if trimmed.is_empty() {
                continue;
            }
            let gitfile_path = PathBuf::from(trimmed);
            let worktree_root = gitfile_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(gitfile_path);
            if !worktree_root.is_dir() {
                continue;
            }
            let canon = worktree_root
                .canonicalize()
                .unwrap_or_else(|_| worktree_root.clone());
            if canon != current_toplevel {
                candidate_roots.insert(canon, worktree_root);
            }
        }
    }

    let mut siblings = Vec::new();
    let mut all_overlaps = BTreeSet::new();
    for (canon_path, _) in candidate_roots {
        let branch = git_stdout(&canon_path, &["rev-parse", "--abbrev-ref", "HEAD"])
            .unwrap_or_else(|| "detached".to_string());
        let sibling_modified = modified_packages_in_worktree(
            &canon_path,
            ws_prefix_in_repo.as_deref(),
            member_rel_paths,
        );
        let overlap: Vec<String> = sibling_modified
            .intersection(&current_modified_set)
            .cloned()
            .collect();
        for pkg in &overlap {
            all_overlaps.insert(pkg.clone());
        }
        siblings.push(SiblingWorktreeSummary {
            path: canon_path.display().to_string(),
            branch,
            modified_packages: sibling_modified.into_iter().collect(),
            overlapping_packages: overlap,
        });
    }

    (
        current_modified_set.into_iter().collect(),
        siblings,
        all_overlaps.into_iter().collect(),
    )
}

fn modified_packages_in_worktree(
    repo_root: &Path,
    ws_prefix_in_repo: Option<&str>,
    member_rel_paths: &[(String, String)],
) -> BTreeSet<String> {
    let Some(status) = git_stdout_raw(repo_root, &["status", "--porcelain=v1", "-uall"]) else {
        return BTreeSet::new();
    };
    let mut modified = BTreeSet::new();
    for line in status.lines() {
        if line.len() < 4 {
            continue;
        }
        let path_part = line[3..].trim();
        let file_path = path_part
            .rsplit_once(" -> ")
            .map_or(path_part, |(_, dst)| dst)
            .trim_matches('"');
        let normalized = file_path.replace('\\', "/");
        let rel_to_ws = match ws_prefix_in_repo {
            Some(prefix) => {
                let with_slash = format!("{prefix}/");
                match normalized.strip_prefix(&with_slash) {
                    Some(rest) => rest,
                    None => continue,
                }
            }
            None => normalized.as_str(),
        };
        for (member_path, member_name) in member_rel_paths {
            if rel_to_ws == member_path
                || rel_to_ws
                    .strip_prefix(member_path.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                modified.insert(member_name.clone());
                break;
            }
        }
    }
    modified
}

fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    git_stdout_raw(dir, args)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn git_stdout_raw(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn print_human_context(report: &WorkspaceContextReport) {
    println!(
        "{} ({}, {} packages)",
        install_ui::section(&report.root.name),
        report.root.workspace_kind,
        report.member_count
    );
    if !report.root_tasks.is_empty() {
        println!(
            "  {} {}",
            install_ui::dim("root tasks:"),
            report.root_tasks.join(", ")
        );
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
            member.internal_dependencies.join(", ")
        };
        let scripts = if member.scripts.is_empty() {
            "-".to_string()
        } else {
            member.scripts.join(", ")
        };
        table.row([
            install_ui::cyan(&member.name),
            install_ui::dim(&member.path),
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
            let status = if sibling.overlapping_packages.is_empty() {
                if sibling.modified_packages.is_empty() {
                    "clean".to_string()
                } else {
                    format!("editing {}", sibling.modified_packages.join(", "))
                }
            } else {
                format!(
                    "OVERLAP on {} (editing {})",
                    sibling.overlapping_packages.join(", "),
                    sibling.modified_packages.join(", ")
                )
            };
            println!(
                "  {} [{}] — {}",
                install_ui::cyan(&sibling.branch),
                install_ui::dim(&sibling.path),
                status
            );
        }
    }
}
