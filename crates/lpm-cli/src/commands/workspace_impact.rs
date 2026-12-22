//! `lpm workspace impact <path> [--json]` — file-level and package-level
//! reverse impact analysis across all 4 module edge classes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use lpm_ast::edges::{
    EdgeResolutionVia, MemberEdgeScan, ModuleEdgeKind, WorkspaceEdgeTarget, resolve_edge_targets,
    resolve_member_relative_to_workspace, scan_member_edges_checked,
};
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_task::graph::WorkspaceGraph;
use rayon::prelude::*;

use crate::install_ui;

const MODULE_PROBE_EXTENSIONS: &[&str] = &[
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".d.mts", ".d.cts",
];
const MODULE_INDEX_FILES: &[&str] = &[
    "index.ts",
    "index.tsx",
    "index.mts",
    "index.cts",
    "index.js",
    "index.jsx",
    "index.mjs",
    "index.cjs",
    "index.d.ts",
];

#[derive(Debug, Clone, serde::Serialize)]
pub struct WorkspaceImpactReport {
    pub success: bool,
    pub target: ImpactTarget,
    pub focus: crate::workspace_focus::WorkspaceFocusEnvelope,
    pub direct_importers: Vec<ImpactFileReference>,
    pub transitive_importers: Vec<ImpactFileReference>,
    pub affected_members: Vec<ImpactMemberSummary>,
    pub recommended_verify: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus_warning: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImpactTarget {
    pub path: String,
    pub kind: &'static str,
    pub member: String,
    pub member_path: String,
    pub exported_bindings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct ImpactFileReference {
    pub file: String,
    pub member: String,
    pub line: usize,
    pub specifier: String,
    pub edge_kind: ModuleEdgeKind,
    pub via: EdgeResolutionVia,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImpactMemberSummary {
    pub name: String,
    pub path: String,
    pub reason: &'static str,
    pub in_focus: bool,
}

pub fn run_impact(cwd: &Path, raw_target: &str, json_output: bool) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. `lpm workspace impact` requires a monorepo workspace."
                    .to_string(),
            )
        })?;

    let report = compute_workspace_impact(&workspace, cwd, raw_target)?;

    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    print_human_impact(&report);
    Ok(())
}

pub fn compute_workspace_impact(
    workspace: &lpm_workspace::Workspace,
    cwd: &Path,
    raw_target: &str,
) -> Result<WorkspaceImpactReport, LpmError> {
    if raw_target.trim().is_empty() {
        return Err(LpmError::Workspace(
            "target path cannot be empty. Usage: lpm workspace impact <path>".to_string(),
        ));
    }

    let canonical_root = workspace.root.canonicalize().map_err(LpmError::Io)?;
    let (target_canonical, target_rel_posix, target_is_dir) =
        resolve_target_under_workspace(&canonical_root, cwd, raw_target)?;

    let graph = WorkspaceGraph::from_workspace(workspace);
    let focus = crate::workspace_focus::resolve_workspace_focus(workspace, &graph)?;

    let member_rel_dirs: Vec<String> = workspace
        .members
        .iter()
        .map(|member| relative_posix_path(&canonical_root, &member.path))
        .collect();

    let owning_member_idx = find_owning_member_index(&member_rel_dirs, &target_rel_posix);

    // Scan every workspace member in parallel (backed by member-sharded binary cache).
    let scans: Vec<MemberEdgeScan> = if workspace.members.len() >= 4 {
        workspace
            .members
            .par_iter()
            .map(|member| {
                scan_member_edges_checked(&member.path).map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to scan source edges in {}: {error}",
                            member.path.display()
                        ),
                    ))
                })
            })
            .collect::<Result<Vec<_>, LpmError>>()?
    } else {
        workspace
            .members
            .iter()
            .map(|member| {
                scan_member_edges_checked(&member.path).map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to scan source edges in {}: {error}",
                            member.path.display()
                        ),
                    ))
                })
            })
            .collect::<Result<Vec<_>, LpmError>>()?
    };

    // Index all scanned source files by workspace-relative POSIX path.
    let mut file_owner: HashMap<String, usize> = HashMap::new();
    let mut exports_by_file: HashMap<String, Vec<String>> = HashMap::new();
    for (idx, scan) in scans.iter().enumerate() {
        let rel_dir = &member_rel_dirs[idx];
        for file in &scan.files {
            let ws_rel = join_workspace_rel(rel_dir, &file.relative_path);
            file_owner.insert(ws_rel.clone(), idx);
            exports_by_file.insert(ws_rel, file.exported_bindings.clone());
        }
    }

    // Index member package names -> member index, plus exported entrypoints.
    let mut member_by_name: HashMap<&str, usize> = HashMap::new();
    let mut member_exports_raw: Vec<Option<serde_json::Value>> =
        Vec::with_capacity(workspace.members.len());
    for (idx, member) in workspace.members.iter().enumerate() {
        member_by_name.insert(graph.members[idx].name.as_str(), idx);
        member_exports_raw.push(read_package_json_value(&member.path));
    }

    // Build reverse file-import adjacency list:
    // target_ws_file -> Vec<ImpactFileReference>
    let mut reverse_file_edges: HashMap<String, Vec<ImpactFileReference>> = HashMap::new();
    let mut member_ast_reverse_edges: Vec<BTreeSet<usize>> =
        vec![BTreeSet::new(); workspace.members.len()];

    for (src_idx, scan) in scans.iter().enumerate() {
        let src_rel_dir = &member_rel_dirs[src_idx];
        let src_member_name = &graph.members[src_idx].name;
        for file in &scan.files {
            let src_ws_file = join_workspace_rel(src_rel_dir, &file.relative_path);
            for edge in &file.edges {
                let resolved_targets = resolve_edge_targets(src_rel_dir, edge, scan);
                for target in resolved_targets {
                    match target {
                        WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path,
                            via,
                        } => {
                            if let Some(resolved_file) =
                                probe_workspace_file(&workspace_rel_path, &file_owner)
                            {
                                if resolved_file == src_ws_file {
                                    continue;
                                }
                                if let Some(&dst_idx) = file_owner.get(&resolved_file)
                                    && dst_idx != src_idx
                                {
                                    member_ast_reverse_edges[dst_idx].insert(src_idx);
                                }
                                reverse_file_edges.entry(resolved_file).or_default().push(
                                    ImpactFileReference {
                                        file: src_ws_file.clone(),
                                        member: src_member_name.clone(),
                                        line: edge.line,
                                        specifier: edge.specifier.clone(),
                                        edge_kind: edge.kind,
                                        via,
                                    },
                                );
                            } else if let Some(dst_idx) =
                                find_owning_member_index(&member_rel_dirs, &workspace_rel_path)
                                && dst_idx != src_idx
                            {
                                member_ast_reverse_edges[dst_idx].insert(src_idx);
                            }
                        }
                        WorkspaceEdgeTarget::Package {
                            package_name,
                            subpath,
                            via,
                        } => {
                            let Some(&dst_idx) = member_by_name.get(package_name.as_str()) else {
                                continue;
                            };
                            if dst_idx != src_idx {
                                member_ast_reverse_edges[dst_idx].insert(src_idx);
                            }
                            let entry_files = resolve_member_entrypoint_files(
                                &member_rel_dirs[dst_idx],
                                member_exports_raw[dst_idx].as_ref(),
                                subpath.as_deref(),
                                &file_owner,
                            );
                            for entry_file in entry_files {
                                if entry_file == src_ws_file {
                                    continue;
                                }
                                reverse_file_edges.entry(entry_file).or_default().push(
                                    ImpactFileReference {
                                        file: src_ws_file.clone(),
                                        member: src_member_name.clone(),
                                        line: edge.line,
                                        specifier: edge.specifier.clone(),
                                        edge_kind: edge.kind,
                                        via,
                                    },
                                );
                            }
                        }
                        WorkspaceEdgeTarget::EscapesWorkspace { .. } => {}
                    }
                }
            }
        }
    }

    // Determine seed files inside the target path.
    let mut seed_files: BTreeSet<String> = BTreeSet::new();
    let mut target_exports: BTreeSet<String> = BTreeSet::new();
    if target_is_dir {
        let prefix = if target_rel_posix == "." {
            String::new()
        } else {
            format!("{target_rel_posix}/")
        };
        for file in file_owner.keys() {
            if prefix.is_empty() || file.starts_with(&prefix) {
                seed_files.insert(file.clone());
                if let Some(bindings) = exports_by_file.get(file) {
                    target_exports.extend(bindings.iter().cloned());
                }
            }
        }
    } else if file_owner.contains_key(&target_rel_posix) {
        seed_files.insert(target_rel_posix.clone());
        if let Some(bindings) = exports_by_file.get(&target_rel_posix) {
            target_exports.extend(bindings.iter().cloned());
        }
    }

    // Direct importers: files outside `seed_files` that have an edge directly
    // into any seed file.
    let mut direct_set: BTreeSet<ImpactFileReference> = BTreeSet::new();
    let mut visited_files: HashSet<String> = seed_files.iter().cloned().collect();
    let mut queue: VecDeque<String> = VecDeque::new();

    for seed in &seed_files {
        if let Some(refs) = reverse_file_edges.get(seed) {
            for r in refs {
                if !seed_files.contains(&r.file) {
                    direct_set.insert(r.clone());
                    if visited_files.insert(r.file.clone()) {
                        queue.push_back(r.file.clone());
                    }
                }
            }
        }
    }

    let direct_file_paths: HashSet<String> = direct_set.iter().map(|r| r.file.clone()).collect();
    let mut transitive_set: BTreeSet<ImpactFileReference> = BTreeSet::new();

    while let Some(current) = queue.pop_front() {
        if let Some(refs) = reverse_file_edges.get(&current) {
            for r in refs {
                if !seed_files.contains(&r.file) && !direct_file_paths.contains(&r.file) {
                    transitive_set.insert(r.clone());
                }
                if visited_files.insert(r.file.clone()) {
                    queue.push_back(r.file.clone());
                }
            }
        }
    }

    let direct_importers: Vec<ImpactFileReference> = direct_set.into_iter().collect();
    let transitive_importers: Vec<ImpactFileReference> = transitive_set.into_iter().collect();

    // Build complete package-level reverse adjacency (manifest WorkspaceGraph +
    // local `link:`/`file:` deps + AST cross-member edges).
    let mut combined_member_reverse = vec![BTreeSet::new(); workspace.members.len()];
    for (idx, rev_list) in graph.reverse_edges.iter().enumerate() {
        combined_member_reverse[idx].extend(rev_list.iter().copied());
    }
    add_local_path_manifest_reverse_edges(
        workspace,
        &canonical_root,
        &member_rel_dirs,
        &mut combined_member_reverse,
    );
    for (idx, ast_revs) in member_ast_reverse_edges.iter().enumerate() {
        combined_member_reverse[idx].extend(ast_revs.iter().copied());
    }

    // Track highest-priority reason per affected member index.
    let mut member_reasons: BTreeMap<usize, &'static str> = BTreeMap::new();
    let mut member_queue: VecDeque<usize> = VecDeque::new();

    if let Some(owner_idx) = owning_member_idx {
        member_reasons.insert(owner_idx, "target");
        member_queue.push_back(owner_idx);
    }
    for r in &direct_importers {
        if let Some(&idx) = member_by_name.get(r.member.as_str()) {
            member_reasons.entry(idx).or_insert("direct_import");
            member_queue.push_back(idx);
        }
    }
    for r in &transitive_importers {
        if let Some(&idx) = member_by_name.get(r.member.as_str()) {
            member_reasons.entry(idx).or_insert("transitive_import");
            member_queue.push_back(idx);
        }
    }
    while let Some(cur) = member_queue.pop_front() {
        for &rev in &combined_member_reverse[cur] {
            if let std::collections::btree_map::Entry::Vacant(slot) = member_reasons.entry(rev) {
                slot.insert("manifest_dependent");
                member_queue.push_back(rev);
            }
        }
    }

    let mut affected_members: Vec<ImpactMemberSummary> = member_reasons
        .into_iter()
        .map(|(idx, reason)| ImpactMemberSummary {
            name: graph.members[idx].name.clone(),
            path: member_rel_dirs[idx].clone(),
            reason,
            in_focus: !focus.active || focus.member_indices.contains(&idx),
        })
        .collect();
    affected_members.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.name.cmp(&b.name)));

    let focus_envelope = focus.to_envelope();
    let out_of_focus: Vec<&str> = affected_members
        .iter()
        .filter(|m| !m.in_focus)
        .map(|m| m.name.as_str())
        .collect();

    let (target_member_name, target_member_path) = match owning_member_idx {
        Some(idx) => (
            graph.members[idx].name.clone(),
            member_rel_dirs[idx].clone(),
        ),
        None => {
            let root_name = workspace
                .root_package
                .name
                .clone()
                .unwrap_or_else(|| "root".to_string());
            (root_name, ".".to_string())
        }
    };

    let focus_warning = if !out_of_focus.is_empty() {
        let expand_expr = if target_member_path != "." {
            format!("...{target_member_name}")
        } else {
            out_of_focus.join(" ")
        };
        Some(format!(
            "active focus excludes {} affected member(s) ({}). Expand with: lpm workspace focus '{expand_expr}'",
            out_of_focus.len(),
            out_of_focus.join(", ")
        ))
    } else {
        None
    };

    let recommended_verify = if affected_members.is_empty() {
        "lpm verify --affected --json".to_string()
    } else if affected_members.len() <= 4 {
        let flags = affected_members
            .iter()
            .map(|m| format!("--filter {}", shell_quote_simple(&m.name)))
            .collect::<Vec<_>>()
            .join(" ");
        format!("lpm verify {flags} --json")
    } else {
        "lpm verify --affected --json".to_string()
    };

    let _ = target_canonical;
    Ok(WorkspaceImpactReport {
        success: true,
        target: ImpactTarget {
            path: target_rel_posix,
            kind: if target_is_dir { "directory" } else { "file" },
            member: target_member_name,
            member_path: target_member_path,
            exported_bindings: target_exports.into_iter().collect(),
        },
        focus: focus_envelope,
        direct_importers,
        transitive_importers,
        affected_members,
        recommended_verify,
        focus_warning,
    })
}

fn resolve_target_under_workspace(
    canonical_root: &Path,
    cwd: &Path,
    raw_target: &str,
) -> Result<(PathBuf, String, bool), LpmError> {
    let target_path = Path::new(raw_target);
    let candidate = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        let from_cwd = cwd.join(target_path);
        if from_cwd.exists() || from_cwd.symlink_metadata().is_ok() {
            from_cwd
        } else {
            canonical_root.join(target_path)
        }
    };

    if candidate.symlink_metadata().is_err() {
        return Err(LpmError::Workspace(format!(
            "target path does not exist: {raw_target}"
        )));
    }

    let canonical_target = candidate.canonicalize().map_err(LpmError::Io)?;
    if !canonical_target.starts_with(canonical_root) {
        return Err(LpmError::Workspace(format!(
            "target path escapes workspace root: {raw_target}"
        )));
    }

    let rel = relative_posix_path(canonical_root, &canonical_target);
    let is_dir = canonical_target.is_dir();
    Ok((canonical_target, rel, is_dir))
}

fn relative_posix_path(workspace_root: &Path, path: &Path) -> String {
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let rel = canonical_path
        .strip_prefix(workspace_root)
        .or_else(|_| path.strip_prefix(workspace_root))
        .unwrap_or(path);
    let rendered = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if rendered.is_empty() {
        ".".to_string()
    } else {
        rendered
    }
}

fn join_workspace_rel(member_rel_dir: &str, file_rel: &str) -> String {
    if member_rel_dir.is_empty() || member_rel_dir == "." {
        file_rel.to_owned()
    } else {
        format!("{}/{}", member_rel_dir.trim_end_matches('/'), file_rel)
    }
}

fn find_owning_member_index(member_rel_dirs: &[String], target_rel_posix: &str) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (idx, rel_dir) in member_rel_dirs.iter().enumerate() {
        let matches = rel_dir == "."
            || target_rel_posix == rel_dir
            || target_rel_posix
                .strip_prefix(rel_dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if matches {
            let depth = if rel_dir == "." { 0 } else { rel_dir.len() };
            if best.is_none_or(|(_, best_depth)| depth >= best_depth) {
                best = Some((idx, depth));
            }
        }
    }
    best.map(|(idx, _)| idx)
}

fn probe_workspace_file(
    workspace_rel_path: &str,
    file_owner: &HashMap<String, usize>,
) -> Option<String> {
    if file_owner.contains_key(workspace_rel_path) {
        return Some(workspace_rel_path.to_owned());
    }
    // TypeScript ESM convention: `.js` / `.mjs` / `.cjs` / `.jsx` imports
    // resolve to `.ts` / `.tsx` / `.mts` / `.cts` source files.
    for (js_ext, ts_exts) in [
        (".js", &[".ts", ".tsx", ".d.ts"][..]),
        (".mjs", &[".mts", ".d.mts"][..]),
        (".cjs", &[".cts", ".d.cts"][..]),
        (".jsx", &[".tsx"][..]),
    ] {
        if let Some(stem) = workspace_rel_path.strip_suffix(js_ext) {
            for ts_ext in ts_exts {
                let candidate = format!("{stem}{ts_ext}");
                if file_owner.contains_key(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    for ext in MODULE_PROBE_EXTENSIONS {
        let candidate = format!("{workspace_rel_path}{ext}");
        if file_owner.contains_key(&candidate) {
            return Some(candidate);
        }
    }
    let trimmed = workspace_rel_path.trim_end_matches('/');
    for idx_file in MODULE_INDEX_FILES {
        let candidate = if trimmed.is_empty() {
            (*idx_file).to_owned()
        } else {
            format!("{trimmed}/{idx_file}")
        };
        if file_owner.contains_key(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn read_package_json_value(member_dir: &Path) -> Option<serde_json::Value> {
    let text = lpm_common::read_text_file_capped(
        &member_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    serde_json::from_str(lpm_common::strip_utf8_bom_str(&text)).ok()
}

fn resolve_member_entrypoint_files(
    member_rel_dir: &str,
    pkg_json: Option<&serde_json::Value>,
    subpath: Option<&str>,
    file_owner: &HashMap<String, usize>,
) -> Vec<String> {
    let mut raw_targets: Vec<String> = Vec::new();
    let subpath_key = match subpath {
        Some(sub) if !sub.is_empty() => format!("./{}", sub.trim_start_matches("./")),
        _ => ".".to_string(),
    };

    if let Some(pkg) = pkg_json {
        if let Some(exports) = pkg.get("exports") {
            collect_exports_targets_for_subpath(exports, &subpath_key, &mut raw_targets);
        }
        if raw_targets.is_empty() && subpath.is_none() {
            for field in ["source", "main", "module", "types", "typings"] {
                if let Some(s) = pkg.get(field).and_then(serde_json::Value::as_str)
                    && !s.is_empty()
                {
                    raw_targets.push(s.to_owned());
                }
            }
        }
    }

    if raw_targets.is_empty() {
        if let Some(sub) = subpath {
            raw_targets.push(format!("./{sub}"));
        } else {
            raw_targets.push("./src/index".to_string());
            raw_targets.push("./index".to_string());
        }
    }

    let mut resolved = BTreeSet::new();
    for target in raw_targets {
        if let Some(ws_path) = resolve_member_relative_to_workspace(member_rel_dir, &target)
            && let Some(file) = probe_workspace_file(&ws_path, file_owner)
        {
            resolved.insert(file);
        }
    }
    resolved.into_iter().collect()
}

fn collect_exports_targets_for_subpath(
    exports: &serde_json::Value,
    subpath_key: &str,
    out: &mut Vec<String>,
) {
    match exports {
        serde_json::Value::String(s) => {
            if subpath_key == "." {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(arr) => {
            if subpath_key == "." {
                for item in arr {
                    collect_export_leaf_strings(item, 0, out);
                }
            }
        }
        serde_json::Value::Object(map) => {
            let is_subpath_map = map.keys().any(|k| k.starts_with('.'));
            if !is_subpath_map {
                if subpath_key == "." {
                    collect_export_leaf_strings(exports, 0, out);
                }
                return;
            }
            if let Some(exact) = map.get(subpath_key) {
                collect_export_leaf_strings(exact, 0, out);
                return;
            }
            // Wildcard subpath export (e.g. `"./*": "./src/*.ts"`).
            let mut best: Option<(&str, &str, &serde_json::Value)> = None;
            for (pattern, val) in map {
                let Some((prefix, suffix)) = pattern.split_once('*') else {
                    continue;
                };
                if suffix.contains('*') {
                    continue;
                }
                if subpath_key.len() < prefix.len() + suffix.len()
                    || !subpath_key.starts_with(prefix)
                    || !subpath_key.ends_with(suffix)
                {
                    continue;
                }
                if best
                    .is_none_or(|(bp, bs, _)| (prefix.len(), suffix.len()) > (bp.len(), bs.len()))
                {
                    best = Some((prefix, suffix, val));
                }
            }
            if let Some((prefix, suffix, val)) = best {
                let wildcard = &subpath_key[prefix.len()..subpath_key.len() - suffix.len()];
                let mut raw = Vec::new();
                collect_export_leaf_strings(val, 0, &mut raw);
                for item in raw {
                    out.push(item.replace('*', wildcard));
                }
            }
        }
        _ => {}
    }
}

fn collect_export_leaf_strings(value: &serde_json::Value, depth: usize, out: &mut Vec<String>) {
    if depth > 16 || out.len() >= 64 {
        return;
    }
    match value {
        serde_json::Value::String(s) if !s.is_empty() => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_export_leaf_strings(item, depth + 1, out);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_export_leaf_strings(val, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn add_local_path_manifest_reverse_edges(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    member_rel_dirs: &[String],
    reverse_edges: &mut [BTreeSet<usize>],
) {
    let dir_to_idx: HashMap<&str, usize> = member_rel_dirs
        .iter()
        .enumerate()
        .map(|(idx, rel)| (rel.as_str(), idx))
        .collect();

    for (src_idx, member) in workspace.members.iter().enumerate() {
        let all_deps = member
            .package
            .dependencies
            .values()
            .chain(member.package.dev_dependencies.values())
            .chain(member.package.optional_dependencies.values())
            .chain(member.package.peer_dependencies.values());
        for spec in all_deps {
            let local_rel = spec
                .strip_prefix("link:")
                .or_else(|| spec.strip_prefix("file:"));
            let Some(local_rel) = local_rel else {
                continue;
            };
            let target_dir = member.path.join(local_rel);
            let Ok(canonical_target) = target_dir.canonicalize() else {
                continue;
            };
            if !canonical_target.starts_with(canonical_root) {
                continue;
            }
            let rel_posix = relative_posix_path(canonical_root, &canonical_target);
            if let Some(&dst_idx) = dir_to_idx.get(rel_posix.as_str())
                && dst_idx != src_idx
            {
                reverse_edges[dst_idx].insert(src_idx);
            }
        }
    }
}

fn shell_quote_simple(value: &str) -> String {
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'.' | b'_' | b'-'))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn print_human_impact(report: &WorkspaceImpactReport) {
    println!(
        "{} {} ({}, member {})",
        install_ui::section("Workspace impact"),
        install_ui::cyan(&sanitize_terminal_inline(&report.target.path)),
        report.target.kind,
        install_ui::bold(&sanitize_terminal_inline(&report.target.member))
    );
    if !report.target.exported_bindings.is_empty() {
        println!(
            "  {} {}",
            install_ui::dim("exports:"),
            report
                .target
                .exported_bindings
                .iter()
                .map(|b| sanitize_terminal_inline(b).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!(
        "  {} {}",
        install_ui::dim("direct importers:"),
        report.direct_importers.len()
    );
    for r in report.direct_importers.iter().take(15) {
        println!(
            "    - {}:{} ({}) via {}",
            sanitize_terminal_inline(&r.file),
            r.line,
            sanitize_terminal_inline(&r.member),
            sanitize_terminal_inline(&r.specifier)
        );
    }
    if report.direct_importers.len() > 15 {
        println!("    ... and {} more", report.direct_importers.len() - 15);
    }
    if !report.transitive_importers.is_empty() {
        println!(
            "  {} {}",
            install_ui::dim("transitive importers:"),
            report.transitive_importers.len()
        );
    }
    println!(
        "  {} {}",
        install_ui::dim("affected members:"),
        report
            .affected_members
            .iter()
            .map(|m| {
                let focus_tag = if m.in_focus { "" } else { " [outside focus]" };
                format!(
                    "{} ({}){focus_tag}",
                    sanitize_terminal_inline(&m.name),
                    m.reason
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    if let Some(warning) = &report.focus_warning {
        install_ui::warn_untrusted(warning);
    }
    println!(
        "  {} {}",
        install_ui::dim("verify:"),
        install_ui::cyan(&sanitize_terminal_inline(&report.recommended_verify))
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_sample_workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"acme-mono","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();

        let core = root.join("packages/core");
        std::fs::create_dir_all(core.join("src")).unwrap();
        std::fs::write(
            core.join("package.json"),
            r#"{"name":"@acme/core","version":"1.0.0","exports":{".":"./src/index.ts"}}"#,
        )
        .unwrap();
        std::fs::write(
            core.join("src/math.ts"),
            "export function add(a: number, b: number) { return a + b; }\n",
        )
        .unwrap();
        std::fs::write(core.join("src/index.ts"), "export { add } from './math';\n").unwrap();

        let web = root.join("apps/web");
        std::fs::create_dir_all(web.join("src")).unwrap();
        std::fs::write(
            web.join("package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            web.join("src/app.ts"),
            "import { add } from '@acme/core';\nexport const result = add(1, 2);\n",
        )
        .unwrap();

        let admin = root.join("apps/admin");
        std::fs::create_dir_all(admin.join("src")).unwrap();
        std::fs::write(
            admin.join("package.json"),
            r##"{
                "name":"@acme/admin",
                "version":"1.0.0",
                "imports": {
                    "#core-math": "../../packages/core/src/math.ts"
                }
            }"##,
        )
        .unwrap();
        std::fs::write(
            admin.join("src/page.ts"),
            "import { add } from '#core-math';\nconsole.log(add(2, 3));\n",
        )
        .unwrap();

        let isolated = root.join("apps/docs");
        std::fs::create_dir_all(isolated.join("src")).unwrap();
        std::fs::write(
            isolated.join("package.json"),
            r#"{"name":"@acme/docs","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(isolated.join("src/index.ts"), "export const ok = true;\n").unwrap();

        dir
    }

    #[test]
    fn workspace_impact_traces_reexports_bare_imports_and_subpath_imports() {
        let dir = create_sample_workspace();
        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let report =
            compute_workspace_impact(&ws, dir.path(), "packages/core/src/math.ts").unwrap();

        assert_eq!(report.target.path, "packages/core/src/math.ts");
        assert_eq!(report.target.member, "@acme/core");
        assert_eq!(report.target.exported_bindings, vec!["add".to_string()]);

        let direct_files: Vec<&str> = report
            .direct_importers
            .iter()
            .map(|r| r.file.as_str())
            .collect();
        assert!(direct_files.contains(&"packages/core/src/index.ts"));
        assert!(direct_files.contains(&"apps/admin/src/page.ts"));

        assert!(
            report
                .transitive_importers
                .iter()
                .any(|r| r.file == "apps/web/src/app.ts")
        );

        let affected_names: Vec<&str> = report
            .affected_members
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert!(affected_names.contains(&"@acme/core"));
        assert!(affected_names.contains(&"@acme/web"));
        assert!(affected_names.contains(&"@acme/admin"));
        assert!(!affected_names.contains(&"@acme/docs"));
    }

    #[test]
    fn workspace_impact_rejects_paths_escaping_workspace_root() {
        let dir = create_sample_workspace();
        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let err = compute_workspace_impact(&ws, dir.path(), "../../../etc/passwd").unwrap_err();
        assert!(
            err.to_string().contains("escapes workspace root")
                || err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );
    }
}
