//! `lpm workspace impact <path> [--json]` — file-level and package-level
//! reverse impact analysis across all 4 module edge classes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use lpm_ast::edges::{
    EdgeResolutionVia, EdgeScanOptions, MemberEdgeScan, ModuleEdgeKind, WorkspaceEdgeTarget,
    expand_wildcard_bounded, is_unc_or_device_path, is_unc_path_inside_allowed_root,
    resolve_absolute_path_in_workspace, resolve_edge_targets_with_lexical_paths,
    resolve_member_relative_to_workspace, run_in_scan_pool, safe_canonicalize_confined,
    safe_canonicalize_unc_checked, scan_member_edges_with_options,
    strip_windows_drive_verbatim_prefix,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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

#[derive(Debug, Clone)]
struct InternalFileEdge {
    reference: ImpactFileReference,
    src_member_idx: Option<usize>,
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
    let (target_rel_posix, target_is_dir) =
        resolve_target_under_workspace(&canonical_root, cwd, raw_target)?;

    let graph = WorkspaceGraph::from_workspace(workspace);
    let focus = crate::workspace_focus::resolve_workspace_focus(workspace, &graph)?;

    let member_rel_dirs: Vec<String> = workspace
        .members
        .iter()
        .map(|member| relative_posix_path(&canonical_root, &member.path))
        .collect();
    let root_name = workspace
        .root_package
        .name
        .clone()
        .unwrap_or_else(|| "root".to_string());
    let root_is_member = member_rel_dirs.iter().any(|rel| rel == ".");

    let owning_member_idx = find_owning_member_index(&member_rel_dirs, &target_rel_posix);

    // Precompute nested child-member subdirs per member so parent members and
    // the workspace root never double-scan nested workspace members.
    let nested_children_by_member: Vec<Vec<String>> = member_rel_dirs
        .iter()
        .enumerate()
        .map(|(i, rel)| {
            member_rel_dirs
                .iter()
                .enumerate()
                .filter_map(|(j, other)| {
                    if i == j {
                        return None;
                    }
                    if rel == "." {
                        (other != ".").then(|| other.clone())
                    } else {
                        other
                            .strip_prefix(rel.as_str())
                            .and_then(|rest| rest.strip_prefix('/'))
                            .map(str::to_owned)
                    }
                })
                .collect()
        })
        .collect();

    // Scan workspace members inside LPM's single bounded scanner thread pool.
    // `edges.rs` shares the active pool without nesting and bounds held batch
    // directory handles, so `allow_parallel: true` safely parallelizes both
    // small/skewed workspaces and large multi-member workspaces without FD exhaustion.
    let member_scans: Vec<MemberEdgeScan> = if workspace.members.len() >= 4 {
        run_in_scan_pool(|| {
            workspace
                .members
                .par_iter()
                .enumerate()
                .map(|(idx, member)| {
                    let opts = EdgeScanOptions {
                        workspace_root: Some(&canonical_root),
                        member_rel_dir: &member_rel_dirs[idx],
                        allow_parallel: true,
                        strict: false,
                        stop_at_nested_packages: true,
                        excluded_member_subdirs: &nested_children_by_member[idx],
                        collect_symlinks: false,
                    };
                    scan_member_edges_with_options(&member.path, &opts).map_err(|error| {
                        LpmError::Io(std::io::Error::new(
                            error.kind(),
                            format!(
                                "failed to scan source edges in {}: {error}",
                                member.path.display()
                            ),
                        ))
                    })
                })
                .collect::<Result<Vec<_>, LpmError>>()
        })?
    } else {
        workspace
            .members
            .iter()
            .enumerate()
            .map(|(idx, member)| {
                let opts = EdgeScanOptions {
                    workspace_root: Some(&canonical_root),
                    member_rel_dir: &member_rel_dirs[idx],
                    allow_parallel: true,
                    strict: false,
                    stop_at_nested_packages: true,
                    excluded_member_subdirs: &nested_children_by_member[idx],
                    collect_symlinks: false,
                };
                scan_member_edges_with_options(&member.path, &opts).map_err(|error| {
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

    let mut warnings: Vec<String> = Vec::new();

    // Also scan workspace-root source files when the root is not itself a member
    // (excluding all member subdirectories). Root-scan directory/budget errors
    // degrade to a warning so unrelated root trees (e.g. unreadable dirs or huge
    // fixture directories) never abort member impact analysis.
    let root_scan: Option<MemberEdgeScan> = if !root_is_member {
        let excluded: Vec<String> = member_rel_dirs
            .iter()
            .filter(|r| r.as_str() != ".")
            .cloned()
            .collect();
        let opts = EdgeScanOptions {
            workspace_root: Some(&canonical_root),
            member_rel_dir: ".",
            allow_parallel: true,
            strict: false,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &excluded,
            collect_symlinks: false,
        };
        match scan_member_edges_with_options(&workspace.root, &opts) {
            Ok(scan) => Some(scan),
            Err(error) => {
                warnings.push(format!("skipped workspace root source scan: {error}"));
                None
            }
        }
    } else {
        None
    };

    const MAX_SKIPPED_WARNINGS: usize = 20;
    let mut skipped_emitted = 0usize;
    let mut skipped_suppressed = 0usize;
    let mut seen_warnings: HashSet<String> = HashSet::new();
    let abs_root_prefix = format!("{}/", canonical_root.display());
    let mut push_skipped_warning = |rel_path: String, reason: &str, is_config: bool| {
        let concise_reason = reason.replace(&abs_root_prefix, "");
        let formatted = if is_config {
            format!("incomplete config {rel_path}: {concise_reason}")
        } else {
            format!("skipped {rel_path}: {concise_reason}")
        };
        if !seen_warnings.insert(formatted.clone()) {
            return;
        }
        if skipped_emitted < MAX_SKIPPED_WARNINGS {
            warnings.push(formatted);
            skipped_emitted += 1;
        } else {
            skipped_suppressed += 1;
        }
    };
    for (idx, scan) in member_scans.iter().enumerate() {
        for skipped in &scan.skipped_files {
            let is_config = skipped.relative_path.ends_with(".json");
            let label = if is_config && canonical_root.join(&skipped.relative_path).exists() {
                skipped.relative_path.clone()
            } else {
                join_workspace_rel(&member_rel_dirs[idx], &skipped.relative_path)
            };
            push_skipped_warning(label, &skipped.reason, is_config);
        }
    }
    if let Some(ref scan) = root_scan {
        for skipped in &scan.skipped_files {
            let is_config = skipped.relative_path.ends_with(".json");
            push_skipped_warning(skipped.relative_path.clone(), &skipped.reason, is_config);
        }
    }
    if skipped_suppressed > 0 {
        warnings.push(format!(
            "suppressed {skipped_suppressed} additional skipped-file warning(s)"
        ));
    }

    // Index all scanned source files by workspace-relative POSIX path.
    let mut file_owner: HashMap<String, Option<usize>> = HashMap::new();
    let mut exports_by_file: HashMap<String, Vec<String>> = HashMap::new();
    for (idx, scan) in member_scans.iter().enumerate() {
        let rel_dir = &member_rel_dirs[idx];
        for file in &scan.files {
            let ws_rel = join_workspace_rel(rel_dir, &file.relative_path);
            file_owner.insert(ws_rel.clone(), Some(idx));
            exports_by_file.insert(ws_rel, file.exported_bindings.clone());
        }
    }
    if let Some(ref scan) = root_scan {
        for file in &scan.files {
            file_owner.insert(file.relative_path.clone(), None);
            exports_by_file.insert(file.relative_path.clone(), file.exported_bindings.clone());
        }
    }

    // Multi-map member package names -> indices (handles duplicate names cleanly),
    // plus an O(depth) directory lookup map (lowercased on macOS/Windows so
    // nested case-insensitive members always pick the deepest match).
    let mut members_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut member_by_dir: HashMap<&str, usize> = HashMap::new();
    let mut member_by_dir_lookup: HashMap<String, usize> = HashMap::new();
    for (idx, rel_dir) in member_rel_dirs.iter().enumerate() {
        members_by_name
            .entry(graph.members[idx].name.as_str())
            .or_default()
            .push(idx);
        member_by_dir.insert(rel_dir.as_str(), idx);
        member_by_dir_lookup.insert(normalize_dir_lookup_key(rel_dir), idx);
    }

    // Reuse the workspace's already-merged catalogs (`package.json` `catalog` /
    // `catalogs` / `workspaces.catalog` / `workspaces.catalogs`,
    // `pnpm-workspace.yaml`, and `.yarnrc.yml`).
    let catalogs = &workspace.root_package.catalogs;

    // Per-member dependency alias map: local dep key -> target workspace member index.
    let member_dep_aliases: Vec<HashMap<String, usize>> = workspace
        .members
        .iter()
        .enumerate()
        .map(|(src_idx, member)| {
            build_member_dep_alias_map(
                src_idx,
                &member.path,
                &member.package,
                &canonical_root,
                &member_by_dir,
                &members_by_name,
                catalogs,
            )
        })
        .collect();
    let root_dep_aliases = build_member_dep_alias_map(
        usize::MAX,
        &workspace.root,
        &workspace.root_package,
        &canonical_root,
        &member_by_dir,
        &members_by_name,
        catalogs,
    );

    // Build reverse file-import adjacency list + AST member reverse edges.
    let mut reverse_file_edges: HashMap<String, Vec<InternalFileEdge>> = HashMap::new();
    let mut member_ast_reverse_edges: Vec<BTreeSet<usize>> =
        vec![BTreeSet::new(); workspace.members.len()];
    let mut probe_buf = String::with_capacity(128);
    let mut entry_cache: HashMap<(usize, Option<String>), Vec<String>> = HashMap::new();

    // Helper closure to ingest one scanned directory (either a member or root).
    let mut ingest_scan = |src_idx: Option<usize>,
                           src_rel_dir: &str,
                           src_member_name: &str,
                           scan: &MemberEdgeScan,
                           dep_aliases: &HashMap<String, usize>| {
        for file in &scan.files {
            let src_ws_file = join_workspace_rel(src_rel_dir, &file.relative_path);
            for edge in &file.edges {
                let resolved_targets = resolve_edge_targets_with_lexical_paths(
                    src_rel_dir,
                    edge,
                    scan,
                    Some(&canonical_root),
                );
                for resolved_entry in resolved_targets {
                    let tsconfig_lexical_path = resolved_entry.tsconfig_lexical_path;
                    match resolved_entry.target {
                        WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path,
                            via,
                        } => {
                            let mut matched_files: Vec<String> = Vec::new();
                            if let Some(found) = probe_workspace_file(
                                &workspace_rel_path,
                                &file_owner,
                                &mut probe_buf,
                            ) {
                                matched_files.push(found);
                            }
                            // Preserve direct match on the explicitly requested non-JS/TS
                            // or compiled file target (e.g. `dist/feature.js` or `data.json`
                            // beside `data.json.d.ts`) independently of extension probing.
                            if !target_is_dir
                                && workspace_rel_path == target_rel_posix
                                && !matched_files.contains(&workspace_rel_path)
                            {
                                matched_files.push(workspace_rel_path.clone());
                            }
                            if via == EdgeResolutionVia::SubpathImports
                                && (matched_files.is_empty()
                                    || (matched_files.len() == 1
                                        && matched_files[0] == workspace_rel_path
                                        && !file_owner.contains_key(&workspace_rel_path)))
                            {
                                let member_sub = if src_rel_dir == "." {
                                    Some(workspace_rel_path.as_str())
                                } else {
                                    workspace_rel_path
                                        .strip_prefix(src_rel_dir)
                                        .and_then(|s| s.strip_prefix('/'))
                                };
                                if let Some(sub) = member_sub {
                                    for build_prefix in ["dist/", "build/"] {
                                        if let Some(rest) = sub.strip_prefix(build_prefix) {
                                            let src_candidate = join_workspace_rel(
                                                src_rel_dir,
                                                &format!("src/{rest}"),
                                            );
                                            if let Some(found) = probe_workspace_file(
                                                &src_candidate,
                                                &file_owner,
                                                &mut probe_buf,
                                            ) && !matched_files.contains(&found)
                                            {
                                                matched_files.push(found);
                                            }
                                        }
                                    }
                                }
                            }
                            if !matched_files.is_empty() {
                                for resolved_file in matched_files {
                                    if resolved_file == src_ws_file {
                                        continue;
                                    }
                                    if let Some(s_idx) = src_idx {
                                        let resolved_dst_idx = match file_owner.get(&resolved_file)
                                        {
                                            Some(owner) => *owner,
                                            None => find_owning_member_by_lookup(
                                                &member_by_dir_lookup,
                                                &resolved_file,
                                            ),
                                        };
                                        if let Some(dst_idx) = resolved_dst_idx
                                            && dst_idx != s_idx
                                        {
                                            member_ast_reverse_edges[dst_idx].insert(s_idx);
                                        }
                                        // Preserve member-level dependency attribution for the
                                        // exact pre-rewrite lexical path when a tsconfig target
                                        // traversed a symlinked output dir (including confirmed
                                        // `baseUrl` matches).
                                        if let Some(ref lex_path) = tsconfig_lexical_path
                                            && let Some(dst_idx) = find_owning_member_by_lookup(
                                                &member_by_dir_lookup,
                                                lex_path,
                                            )
                                            && dst_idx != s_idx
                                        {
                                            member_ast_reverse_edges[dst_idx].insert(s_idx);
                                        }
                                    }
                                    let bucket =
                                        reverse_file_edges.entry(resolved_file).or_default();
                                    if bucket
                                        .last()
                                        .is_none_or(|prev| prev.reference.file != src_ws_file)
                                    {
                                        bucket.push(InternalFileEdge {
                                            reference: ImpactFileReference {
                                                file: src_ws_file.clone(),
                                                member: src_member_name.to_owned(),
                                                line: edge.line,
                                                specifier: edge.specifier.clone(),
                                                edge_kind: edge.kind,
                                                via,
                                            },
                                            src_member_idx: src_idx,
                                        });
                                    }
                                }
                            } else if via != EdgeResolutionVia::TsconfigBaseUrl
                                && let Some(s_idx) = src_idx
                            {
                                if let Some(dst_idx) = find_owning_member_by_lookup(
                                    &member_by_dir_lookup,
                                    &workspace_rel_path,
                                ) && dst_idx != s_idx
                                {
                                    member_ast_reverse_edges[dst_idx].insert(s_idx);
                                }
                                // Always also attribute the exact pre-rewrite lexical owner
                                // even when the canonical target lands inside another member
                                // (e.g. `packages/ui/dist -> ../artifacts/dist/ui`).
                                if let Some(ref lex_path) = tsconfig_lexical_path
                                    && let Some(dst_idx) = find_owning_member_by_lookup(
                                        &member_by_dir_lookup,
                                        lex_path,
                                    )
                                    && dst_idx != s_idx
                                {
                                    member_ast_reverse_edges[dst_idx].insert(s_idx);
                                }
                            }
                        }
                        WorkspaceEdgeTarget::Package {
                            package_name,
                            subpath,
                            via,
                        } => {
                            let target_indices: Vec<usize> = if let Some(&aliased_idx) =
                                dep_aliases.get(package_name.as_str())
                            {
                                vec![aliased_idx]
                            } else if let Some(list) = members_by_name.get(package_name.as_str()) {
                                list.clone()
                            } else {
                                continue;
                            };
                            for dst_idx in target_indices {
                                if let Some(s_idx) = src_idx
                                    && dst_idx != s_idx
                                {
                                    member_ast_reverse_edges[dst_idx].insert(s_idx);
                                }
                                let cache_key = (dst_idx, subpath.clone());
                                let entry_files = entry_cache
                                    .entry(cache_key)
                                    .or_insert_with(|| {
                                        resolve_member_entrypoint_files(
                                            &member_rel_dirs[dst_idx],
                                            member_scans[dst_idx].package_exports.as_ref(),
                                            &member_scans[dst_idx].package_entrypoints,
                                            subpath.as_deref(),
                                            &file_owner,
                                            &mut probe_buf,
                                        )
                                    })
                                    .clone();
                                for entry_file in entry_files {
                                    if entry_file == src_ws_file {
                                        continue;
                                    }
                                    let bucket = reverse_file_edges.entry(entry_file).or_default();
                                    if bucket
                                        .last()
                                        .is_none_or(|prev| prev.reference.file != src_ws_file)
                                    {
                                        bucket.push(InternalFileEdge {
                                            reference: ImpactFileReference {
                                                file: src_ws_file.clone(),
                                                member: src_member_name.to_owned(),
                                                line: edge.line,
                                                specifier: edge.specifier.clone(),
                                                edge_kind: edge.kind,
                                                via,
                                            },
                                            src_member_idx: src_idx,
                                        });
                                    }
                                }
                            }
                        }
                        WorkspaceEdgeTarget::EscapesWorkspace {
                            via: EdgeResolutionVia::TsconfigPath,
                            ..
                        } => {
                            if let Some(s_idx) = src_idx
                                && let Some(ref lex_path) = tsconfig_lexical_path
                                && let Some(dst_idx) =
                                    find_owning_member_by_lookup(&member_by_dir_lookup, lex_path)
                                && dst_idx != s_idx
                            {
                                member_ast_reverse_edges[dst_idx].insert(s_idx);
                            }
                        }
                        WorkspaceEdgeTarget::EscapesWorkspace { .. } => {}
                    }
                }
            }
        }
    };

    for (src_idx, scan) in member_scans.iter().enumerate() {
        ingest_scan(
            Some(src_idx),
            &member_rel_dirs[src_idx],
            &graph.members[src_idx].name,
            scan,
            &member_dep_aliases[src_idx],
        );
    }
    if let Some(ref scan) = root_scan {
        ingest_scan(None, ".", &root_name, scan, &root_dep_aliases);
    }

    // Determine seed files and contained target members.
    let mut seed_files: BTreeSet<String> = BTreeSet::new();
    let mut target_exports: BTreeSet<String> = BTreeSet::new();
    let mut target_member_indices: BTreeSet<usize> = BTreeSet::new();
    if let Some(owner_idx) = owning_member_idx {
        target_member_indices.insert(owner_idx);
    }
    if target_is_dir {
        let prefix = if target_rel_posix == "." {
            String::new()
        } else {
            format!("{target_rel_posix}/")
        };
        for (idx, rel_dir) in member_rel_dirs.iter().enumerate() {
            if prefix.is_empty() || rel_dir == &target_rel_posix || rel_dir.starts_with(&prefix) {
                target_member_indices.insert(idx);
            }
        }
        for (file, owner) in &file_owner {
            if prefix.is_empty() || file.starts_with(&prefix) {
                seed_files.insert(file.clone());
                if let Some(idx) = owner {
                    target_member_indices.insert(*idx);
                }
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
    } else {
        // Non-JS/TS file (e.g. `data.json`, `.css`, `.vue`) or skipped file:
        // still seed exact path so direct relative/`#imports` importers are found.
        seed_files.insert(target_rel_posix.clone());
        warnings.push(format!(
            "target `{target_rel_posix}` is not a scanned JS/TS module; file-level impact reflects direct path references only"
        ));
    }

    // Direct and transitive file-level reverse BFS.
    let mut direct_edges: Vec<InternalFileEdge> = Vec::new();
    let mut direct_seen: BTreeSet<ImpactFileReference> = BTreeSet::new();
    let mut visited_files: HashSet<String> = seed_files.iter().cloned().collect();
    let mut queue: VecDeque<String> = VecDeque::new();

    for seed in &seed_files {
        if let Some(refs) = reverse_file_edges.get(seed) {
            for edge in refs {
                if !seed_files.contains(&edge.reference.file) {
                    if direct_seen.insert(edge.reference.clone()) {
                        direct_edges.push(edge.clone());
                    }
                    if visited_files.insert(edge.reference.file.clone()) {
                        queue.push_back(edge.reference.file.clone());
                    }
                }
            }
        }
    }

    let direct_file_paths: HashSet<String> = direct_seen.iter().map(|r| r.file.clone()).collect();
    let mut transitive_edges: Vec<InternalFileEdge> = Vec::new();
    let mut transitive_seen: BTreeSet<ImpactFileReference> = BTreeSet::new();

    while let Some(current) = queue.pop_front() {
        if let Some(refs) = reverse_file_edges.get(&current) {
            for edge in refs {
                if !seed_files.contains(&edge.reference.file)
                    && !direct_file_paths.contains(&edge.reference.file)
                    && transitive_seen.insert(edge.reference.clone())
                {
                    transitive_edges.push(edge.clone());
                }
                if visited_files.insert(edge.reference.file.clone()) {
                    queue.push_back(edge.reference.file.clone());
                }
            }
        }
    }

    let direct_importers: Vec<ImpactFileReference> = direct_seen.into_iter().collect();
    let transitive_importers: Vec<ImpactFileReference> = transitive_seen.into_iter().collect();

    // Build separate manifest reverse edges and AST reverse edges so we assign
    // accurate `manifest_dependent` vs `ast_dependent` reasons.
    let mut manifest_member_reverse = vec![BTreeSet::new(); workspace.members.len()];
    for (idx, rev_list) in graph.reverse_edges.iter().enumerate() {
        manifest_member_reverse[idx].extend(rev_list.iter().copied());
    }
    for (src_idx, aliases) in member_dep_aliases.iter().enumerate() {
        for &dst_idx in aliases.values() {
            if dst_idx != src_idx {
                manifest_member_reverse[dst_idx].insert(src_idx);
            }
        }
    }

    // Track highest-priority reason per affected member index, queueing each
    // member at most once (eliminates duplicate traversal).
    let mut member_reasons: BTreeMap<usize, &'static str> = BTreeMap::new();
    let mut member_queue: VecDeque<usize> = VecDeque::new();
    let mut queued_members: HashSet<usize> = HashSet::new();

    let mut enqueue_member = |idx: usize, reason: &'static str| {
        member_reasons.entry(idx).or_insert(reason);
        if queued_members.insert(idx) {
            member_queue.push_back(idx);
        }
    };

    for &idx in &target_member_indices {
        enqueue_member(idx, "target");
    }
    for edge in &direct_edges {
        if let Some(idx) = edge.src_member_idx {
            enqueue_member(idx, "direct_import");
        }
    }
    for edge in &transitive_edges {
        if let Some(idx) = edge.src_member_idx {
            enqueue_member(idx, "transitive_import");
        }
    }

    while let Some(cur) = member_queue.pop_front() {
        for &rev in &manifest_member_reverse[cur] {
            if let std::collections::btree_map::Entry::Vacant(slot) = member_reasons.entry(rev) {
                slot.insert("manifest_dependent");
                if queued_members.insert(rev) {
                    member_queue.push_back(rev);
                }
            }
        }
        for &rev in &member_ast_reverse_edges[cur] {
            if let std::collections::btree_map::Entry::Vacant(slot) = member_reasons.entry(rev) {
                slot.insert("ast_dependent");
                if queued_members.insert(rev) {
                    member_queue.push_back(rev);
                }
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
        None => (root_name, ".".to_string()),
    };

    let focus_warning = if !out_of_focus.is_empty() {
        // Drop any `!` negation filters so newly needed members are not
        // subtracted back out by FilterEngine.
        let mut expanded_filters: Vec<String> = focus
            .filters
            .iter()
            .filter(|f| !f.trim_start().starts_with('!'))
            .cloned()
            .collect();
        for missing in &out_of_focus {
            if !expanded_filters.iter().any(|f| f == missing) {
                expanded_filters.push((*missing).to_owned());
            }
        }
        let quoted_args = expanded_filters
            .iter()
            .map(|f| shell_quote_simple(f))
            .collect::<Vec<_>>()
            .join(" ");
        let expand_cmd = if focus.source == crate::workspace_focus::FocusSource::Env {
            let env_val = shell_quote_simple(&expanded_filters.join(","));
            format!("LPM_FOCUS={env_val}")
        } else if expanded_filters.iter().any(|f| f.starts_with('-')) {
            format!("lpm workspace focus -- {quoted_args}")
        } else {
            format!("lpm workspace focus {quoted_args}")
        };
        Some(format!(
            "active focus excludes {} affected member(s) ({}). Expand with: {expand_cmd}",
            out_of_focus.len(),
            out_of_focus.join(", ")
        ))
    } else {
        None
    };

    let recommended_verify = if affected_members.is_empty()
        || (affected_members.len() == workspace.members.len() && workspace.members.len() > 4)
    {
        "lpm verify --json".to_string()
    } else {
        let flags = affected_members
            .iter()
            .map(|m| {
                let quoted = shell_quote_simple(&m.name);
                if m.name.starts_with('-') {
                    format!("--filter={quoted}")
                } else {
                    format!("--filter {quoted}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!("lpm verify {flags} --json")
    };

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
        warnings,
    })
}

fn resolve_target_under_workspace(
    canonical_root: &Path,
    cwd: &Path,
    raw_target: &str,
) -> Result<(String, bool), LpmError> {
    let clean_target = strip_windows_drive_verbatim_prefix(raw_target);
    if is_unc_or_device_path(clean_target)
        && !is_unc_path_inside_allowed_root(clean_target, Some(canonical_root))
    {
        return Err(LpmError::Workspace(format!(
            "target path is outside the workspace or unreadable: {raw_target}"
        )));
    }
    let target_path = Path::new(clean_target);
    let candidate = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        // Walk component-by-component from `cwd` using `symlink_metadata` and
        // hop-by-hop UNC-safe confinement so an ancestor symlink inside `cwd`
        // pointing outside the workspace or to a UNC share never falls back to
        // `canonical_root` (existence oracle) or triggers an outbound SMB probe.
        let cwd_str = cwd.to_string_lossy();
        let mut cursor = std::path::PathBuf::from(strip_windows_drive_verbatim_prefix(&cwd_str));
        let mut hit_outward_symlink = false;
        let mut all_present_under_cwd = true;
        for comp in target_path.components() {
            if matches!(comp, std::path::Component::ParentDir) {
                cursor.pop();
            } else if !matches!(comp, std::path::Component::CurDir) {
                cursor.push(comp);
            }
            if matches!(
                comp,
                std::path::Component::Prefix(_) | std::path::Component::RootDir
            ) {
                continue;
            }
            match cursor.symlink_metadata() {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let Some(canon) = safe_canonicalize_confined(&cursor, canonical_root)
                        else {
                            hit_outward_symlink = true;
                            break;
                        };
                        let canon_str = canon.to_string_lossy();
                        cursor = std::path::PathBuf::from(strip_windows_drive_verbatim_prefix(
                            &canon_str,
                        ));
                    }
                }
                Err(_) => {
                    all_present_under_cwd = false;
                    break;
                }
            }
        }
        if hit_outward_symlink {
            return Err(LpmError::Workspace(format!(
                "target path is outside the workspace or unreadable: {raw_target}"
            )));
        }
        if all_present_under_cwd {
            cursor
        } else {
            canonical_root.join(target_path)
        }
    };

    // Uniform error for missing paths, dangling symlinks, and symlinks pointing
    // outside the workspace so we never expose an external-path existence oracle.
    let Some(canonical_target) = safe_canonicalize_confined(&candidate, canonical_root) else {
        return Err(LpmError::Workspace(format!(
            "target path is outside the workspace or unreadable: {raw_target}"
        )));
    };

    let rel = relative_posix_path(canonical_root, &canonical_target);
    let is_dir = canonical_target.is_dir();
    Ok((rel, is_dir))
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

fn normalize_dir_lookup_key(rel_dir: &str) -> String {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        rel_dir.to_ascii_lowercase()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        rel_dir.to_owned()
    }
}

fn find_owning_member_by_lookup(
    member_by_dir_lookup: &HashMap<String, usize>,
    target_rel_posix: &str,
) -> Option<usize> {
    let key = normalize_dir_lookup_key(target_rel_posix);
    if let Some(&idx) = member_by_dir_lookup.get(key.as_str()) {
        return Some(idx);
    }
    let mut cursor = key.as_str();
    while let Some((parent, _)) = cursor.rsplit_once('/') {
        if let Some(&idx) = member_by_dir_lookup.get(parent) {
            return Some(idx);
        }
        cursor = parent;
    }
    member_by_dir_lookup.get(".").copied()
}

fn find_owning_member_by_map(
    member_by_dir: &HashMap<&str, usize>,
    target_rel_posix: &str,
) -> Option<usize> {
    // Always select the deepest matching member across exact and (on macOS/Windows)
    // case-insensitive directory keys so a nested member like `core/Nested` is
    // never shadowed by its exact-case ancestor `core`.
    let mut best: Option<(usize, usize)> = None;
    if let Some(&idx) = member_by_dir.get(target_rel_posix) {
        return Some(idx);
    }
    let mut cursor = target_rel_posix;
    while let Some((parent, _)) = cursor.rsplit_once('/') {
        if let Some(&idx) = member_by_dir.get(parent) {
            best = Some((idx, parent.len()));
            break;
        }
        cursor = parent;
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        for (dir, &idx) in member_by_dir {
            if *dir == "." {
                continue;
            }
            let matches = target_rel_posix.eq_ignore_ascii_case(dir)
                || (target_rel_posix.len() > dir.len()
                    && target_rel_posix.as_bytes()[dir.len()] == b'/'
                    && target_rel_posix[..dir.len()].eq_ignore_ascii_case(dir));
            if matches && best.is_none_or(|(_, best_len)| dir.len() > best_len) {
                best = Some((idx, dir.len()));
            }
        }
    }
    if let Some((idx, _)) = best {
        return Some(idx);
    }
    member_by_dir.get(".").copied()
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
    file_owner: &HashMap<String, Option<usize>>,
    buf: &mut String,
) -> Option<String> {
    if file_owner.contains_key(workspace_rel_path) {
        return Some(workspace_rel_path.to_owned());
    }
    for (js_ext, ts_exts) in [
        (".js", &[".ts", ".tsx", ".d.ts"][..]),
        (".mjs", &[".mts", ".d.mts", ".ts", ".tsx", ".d.ts"][..]),
        (".cjs", &[".cts", ".d.cts", ".ts", ".tsx", ".d.ts"][..]),
        (".jsx", &[".tsx"][..]),
    ] {
        if let Some(stem) = workspace_rel_path.strip_suffix(js_ext) {
            buf.clear();
            buf.push_str(stem);
            let base_len = buf.len();
            for ts_ext in ts_exts {
                buf.truncate(base_len);
                buf.push_str(ts_ext);
                if file_owner.contains_key(buf.as_str()) {
                    return Some(buf.clone());
                }
            }
        }
    }
    buf.clear();
    buf.push_str(workspace_rel_path);
    let base_len = buf.len();
    for ext in MODULE_PROBE_EXTENSIONS {
        buf.truncate(base_len);
        buf.push_str(ext);
        if file_owner.contains_key(buf.as_str()) {
            return Some(buf.clone());
        }
    }
    let trimmed = workspace_rel_path.trim_end_matches('/');
    buf.clear();
    if !trimmed.is_empty() {
        buf.push_str(trimmed);
        buf.push('/');
    }
    let dir_len = buf.len();
    for idx_file in MODULE_INDEX_FILES {
        buf.truncate(dir_len);
        buf.push_str(idx_file);
        if file_owner.contains_key(buf.as_str()) {
            return Some(buf.clone());
        }
    }
    None
}

enum ExportsSubpathMatch {
    Blocked,
    Targets(Vec<String>),
    Unmatched,
}

fn resolve_member_entrypoint_files(
    member_rel_dir: &str,
    pkg_exports: Option<&serde_json::Value>,
    pkg_entrypoints: &[String],
    subpath: Option<&str>,
    file_owner: &HashMap<String, Option<usize>>,
    probe_buf: &mut String,
) -> Vec<String> {
    let mut raw_targets: Vec<String> = Vec::new();
    let subpath_key = match subpath {
        Some(sub) if !sub.is_empty() => format!("./{}", sub.trim_start_matches("./")),
        _ => ".".to_string(),
    };

    if let Some(exports) = pkg_exports {
        match collect_exports_targets_for_subpath(exports, &subpath_key) {
            ExportsSubpathMatch::Blocked => return Vec::new(),
            ExportsSubpathMatch::Targets(targets) => raw_targets.extend(targets),
            ExportsSubpathMatch::Unmatched => {}
        }
    }
    if raw_targets.is_empty() && subpath.is_none() {
        raw_targets.extend(pkg_entrypoints.iter().cloned());
    }
    if raw_targets.is_empty()
        && let Some(sub) = subpath
    {
        raw_targets.push(format!("./{sub}"));
    }

    let mut resolved = BTreeSet::new();
    let mut try_target = |resolved: &mut BTreeSet<String>, target: &str| -> bool {
        if let Some(ws_path) = resolve_member_relative_to_workspace(member_rel_dir, target)
            && let Some(file) = probe_workspace_file(&ws_path, file_owner, probe_buf)
        {
            resolved.insert(file);
            return true;
        }
        false
    };

    // Resolve each declared target; if a specific target points at skipped
    // build output (`./dist/foo.js`, `./build/index.mjs`) that isn't indexed,
    // immediately map THAT target to `./src/...` even when sibling targets
    // (such as `types: "./types/index.d.ts"`) resolved directly.
    for target in &raw_targets {
        if !try_target(&mut resolved, target) {
            let trimmed = target.strip_prefix("./").unwrap_or(target);
            for build_prefix in ["dist/", "build/"] {
                if let Some(rest) = trimmed.strip_prefix(build_prefix) {
                    try_target(&mut resolved, &format!("./src/{rest}"));
                }
            }
        }
    }

    if resolved.is_empty() {
        if let Some(sub) = subpath {
            try_target(&mut resolved, &format!("./src/{sub}"));
            try_target(&mut resolved, &format!("./{sub}"));
        } else {
            for ep in pkg_entrypoints {
                try_target(&mut resolved, ep);
            }
            if resolved.is_empty() {
                try_target(&mut resolved, "./src/index");
                try_target(&mut resolved, "./index");
            }
        }
    }

    resolved.into_iter().collect()
}

fn collect_exports_targets_for_subpath(
    exports: &serde_json::Value,
    subpath_key: &str,
) -> ExportsSubpathMatch {
    let mut out = Vec::new();
    let mut saw_null = false;
    match exports {
        serde_json::Value::Null => return ExportsSubpathMatch::Blocked,
        serde_json::Value::String(s) => {
            if subpath_key == "." {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(arr) => {
            if subpath_key == "." {
                for item in arr {
                    collect_export_leaf_strings(item, 0, &mut out, &mut saw_null);
                }
            }
        }
        serde_json::Value::Object(map) => {
            let is_subpath_map = map.keys().any(|k| k.starts_with('.'));
            if !is_subpath_map {
                if subpath_key == "." {
                    collect_export_leaf_strings(exports, 0, &mut out, &mut saw_null);
                }
            } else if let Some(exact) = map.get(subpath_key) {
                collect_export_leaf_strings(exact, 0, &mut out, &mut saw_null);
                if out.is_empty() && saw_null {
                    return ExportsSubpathMatch::Blocked;
                }
            } else {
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
                    if best.is_none_or(|(bp, bs, _)| {
                        (prefix.len(), suffix.len()) > (bp.len(), bs.len())
                    }) {
                        best = Some((prefix, suffix, val));
                    }
                }
                if let Some((prefix, suffix, val)) = best {
                    let wildcard = &subpath_key[prefix.len()..subpath_key.len() - suffix.len()];
                    let mut raw = Vec::new();
                    collect_export_leaf_strings(val, 0, &mut raw, &mut saw_null);
                    if raw.is_empty() && saw_null {
                        return ExportsSubpathMatch::Blocked;
                    }
                    for item in raw {
                        if let Some(expanded) = expand_wildcard_bounded(&item, wildcard) {
                            out.push(expanded);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    if !out.is_empty() {
        ExportsSubpathMatch::Targets(out)
    } else if saw_null {
        ExportsSubpathMatch::Blocked
    } else {
        ExportsSubpathMatch::Unmatched
    }
}

fn collect_export_leaf_strings(
    value: &serde_json::Value,
    depth: usize,
    out: &mut Vec<String>,
    saw_null: &mut bool,
) {
    if depth > 16 || out.len() >= 64 {
        return;
    }
    match value {
        serde_json::Value::Null => *saw_null = true,
        serde_json::Value::String(s) if !s.is_empty() => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_export_leaf_strings(item, depth + 1, out, saw_null);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_export_leaf_strings(val, depth + 1, out, saw_null);
            }
        }
        _ => {}
    }
}

pub(crate) fn expand_catalog_spec<'a>(
    dep_key: &str,
    spec: &'a str,
    catalogs: &'a HashMap<String, HashMap<String, String>>,
) -> &'a str {
    let trimmed = spec.trim();
    match lpm_workspace::resolve_catalog_reference(dep_key, trimmed, catalogs) {
        Ok(Some(resolved)) => resolved,
        _ => trimmed,
    }
}

/// Resolve a manifest dependency `(dep_key, dep_spec)` to a workspace member
/// index when it uses a local/workspace/aliased protocol (`workspace:../`,
/// `workspace:<pkg>@*`, `npm:<pkg>@*`, `link:`, `file:`, `portal:`, `catalog:`).
pub(crate) fn resolve_manifest_dep_to_member(
    member_dir: &Path,
    canonical_root: &Path,
    dep_key: &str,
    raw_spec: &str,
    member_by_dir: &HashMap<&str, usize>,
    members_by_name: &HashMap<&str, Vec<usize>>,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Option<usize> {
    let spec = expand_catalog_spec(dep_key, raw_spec, catalogs);

    // 1. Local directory protocols: `link:`, `file:`, bare local paths (`./`, `../`, `/`), `portal:`, `workspace:./`, `workspace:../`
    let local_rel = spec
        .strip_prefix("link:")
        .or_else(|| lpm_resolver::specifier::local_file_specifier_path(spec))
        .or_else(|| spec.strip_prefix("portal:"))
        .or_else(|| {
            spec.strip_prefix("workspace:").and_then(|rest| {
                (rest == "." || rest == ".." || rest.starts_with("./") || rest.starts_with("../"))
                    .then_some(rest)
            })
        });
    if let Some(raw_rel) = local_rel {
        // Strip a Windows verbatim drive prefix (`\\?\C:\...`) BEFORE checking
        // `is_unc_or_device_path` so canonicalized Windows paths work while
        // `\\?\UNC\...` and `\\?\GLOBALROOT\...` remain rejected.
        let rel = strip_windows_drive_verbatim_prefix(raw_rel);
        if is_unc_or_device_path(rel) && !is_unc_path_inside_allowed_root(rel, Some(canonical_root))
        {
            return None;
        }
        let is_windows_drive = rel.len() >= 3
            && rel.as_bytes()[0].is_ascii_alphabetic()
            && rel.as_bytes()[1] == b':'
            && matches!(rel.as_bytes()[2], b'/' | b'\\');
        let rel_posix = if rel.starts_with('/') || is_windows_drive || Path::new(rel).is_absolute()
        {
            resolve_absolute_manifest_dep(rel, canonical_root)?
        } else {
            resolve_relative_manifest_dep(member_dir, rel, canonical_root)?
        };
        return find_owning_member_by_map(member_by_dir, &rel_posix);
    }

    // 2. Aliased package protocols: `workspace:<pkg>@<range>` or `npm:<pkg>@<range>`
    if let Some(rest) = spec
        .strip_prefix("workspace:")
        .or_else(|| spec.strip_prefix("npm:"))
        && let Some(target_pkg) = parse_aliased_package_name(rest)
        && let Some(indices) = members_by_name.get(target_pkg)
        && indices.len() == 1
    {
        return Some(indices[0]);
    }

    None
}

fn resolve_absolute_manifest_dep(raw: &str, canonical_root: &Path) -> Option<String> {
    let candidate = Path::new(raw);
    if let Some(canon) = safe_canonicalize_confined(candidate, canonical_root) {
        return Some(relative_posix_path(canonical_root, &canon));
    }

    // Walk forward through existing prefix components, expanding every symlink
    // hop-by-hop via `safe_canonicalize_unc_checked` BEFORE allowing subsequent
    // components to traverse it, so multi-hop UNC chains and dangling/outward
    // symlinks fail closed while unbuilt subdirectories (and macOS `/var` ->
    // `/private/var`) resolve safely.
    let mut cursor = std::path::PathBuf::new();
    let mut deepest_existing: Option<std::path::PathBuf> = None;
    let mut tail_components: Vec<String> = Vec::new();
    let mut missing_started = false;
    for comp in candidate.components() {
        if missing_started {
            tail_components.push(comp.as_os_str().to_string_lossy().into_owned());
            continue;
        }
        if matches!(comp, std::path::Component::ParentDir) {
            cursor.pop();
        } else if !matches!(comp, std::path::Component::CurDir) {
            cursor.push(comp);
        }
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match cursor.symlink_metadata() {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canon = safe_canonicalize_unc_checked(&cursor, Some(canonical_root))?;
                    let canon_str = canon.to_string_lossy();
                    cursor =
                        std::path::PathBuf::from(strip_windows_drive_verbatim_prefix(&canon_str));
                }
                deepest_existing = Some(cursor.clone());
            }
            Err(_) => {
                missing_started = true;
                tail_components.push(comp.as_os_str().to_string_lossy().into_owned());
            }
        }
    }
    if let Some(existing) = deepest_existing {
        let canon_anc = safe_canonicalize_confined(&existing, canonical_root)?;
        let anc_rel = relative_posix_path(canonical_root, &canon_anc);
        return resolve_member_relative_to_workspace(&anc_rel, &tail_components.join("/"));
    }

    resolve_absolute_path_in_workspace(raw, canonical_root)
}

fn resolve_relative_manifest_dep(
    member_dir: &Path,
    rel: &str,
    canonical_root: &Path,
) -> Option<String> {
    // Strip any Windows verbatim drive prefix (`\\?\C:\...`) before walking so
    // `Component::ParentDir` (`..`) never encounters verbatim non-normalization.
    let member_str = member_dir.to_string_lossy();
    let mut cursor = std::path::PathBuf::from(strip_windows_drive_verbatim_prefix(&member_str));
    let mut deepest_existing: Option<std::path::PathBuf> = None;
    let mut tail_components: Vec<String> = Vec::new();
    let mut missing_started = false;
    for comp in Path::new(rel).components() {
        if missing_started {
            tail_components.push(comp.as_os_str().to_string_lossy().into_owned());
            continue;
        }
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir => {
                cursor.pop();
            }
            other => cursor.push(other),
        }
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match cursor.symlink_metadata() {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    // Verify symlink hop-by-hop BEFORE allowing the next
                    // component's `symlink_metadata()` to traverse it.
                    let canon = safe_canonicalize_confined(&cursor, canonical_root)?;
                    let canon_str = canon.to_string_lossy();
                    cursor =
                        std::path::PathBuf::from(strip_windows_drive_verbatim_prefix(&canon_str));
                }
                deepest_existing = Some(cursor.clone());
            }
            Err(_) => {
                missing_started = true;
                tail_components.push(comp.as_os_str().to_string_lossy().into_owned());
            }
        }
    }
    if !missing_started {
        let canon = safe_canonicalize_confined(&cursor, canonical_root)?;
        return Some(relative_posix_path(canonical_root, &canon));
    }
    // Canonicalize the deepest existing prefix safely (preserving in-workspace
    // symlinks and rejecting outward/dangling/UNC symlinks) before applying the
    // unbuilt tail (e.g. `file:./core_link/dist` -> `packages/core/dist`).
    let existing = deepest_existing.unwrap_or_else(|| member_dir.to_path_buf());
    let canon_anc = safe_canonicalize_confined(&existing, canonical_root)?;
    let anc_rel = relative_posix_path(canonical_root, &canon_anc);
    resolve_member_relative_to_workspace(&anc_rel, &tail_components.join("/"))
}

fn parse_aliased_package_name(rest: &str) -> Option<&str> {
    if rest.is_empty() || matches!(rest.as_bytes()[0], b'*' | b'^' | b'~' | b'.' | b'/') {
        return None;
    }
    let name = if let Some(after_at) = rest.strip_prefix('@') {
        match after_at.find('@') {
            Some(pos) => &rest[..pos + 1],
            None => rest,
        }
    } else {
        match rest.find('@') {
            Some(pos) => &rest[..pos],
            None => rest,
        }
    };
    (!name.is_empty()).then_some(name)
}

fn build_member_dep_alias_map(
    src_idx: usize,
    member_dir: &Path,
    package: &lpm_workspace::PackageJson,
    canonical_root: &Path,
    member_by_dir: &HashMap<&str, usize>,
    members_by_name: &HashMap<&str, Vec<usize>>,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> HashMap<String, usize> {
    let mut aliases = HashMap::new();
    let all_deps = package
        .dependencies
        .iter()
        .chain(package.dev_dependencies.iter())
        .chain(package.optional_dependencies.iter())
        .chain(package.peer_dependencies.iter());
    for (dep_key, dep_spec) in all_deps {
        if let Some(dst_idx) = resolve_manifest_dep_to_member(
            member_dir,
            canonical_root,
            dep_key,
            dep_spec,
            member_by_dir,
            members_by_name,
            catalogs,
        ) && dst_idx != src_idx
        {
            aliases.insert(dep_key.clone(), dst_idx);
        }
    }
    aliases
}

fn shell_quote_simple(value: &str) -> String {
    if !value.is_empty()
        && value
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
    for warning in &report.warnings {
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
    fn workspace_impact_handles_parent_directories_root_files_dist_exports_and_aliases() {
        let dir = create_sample_workspace();
        let root = dir.path();

        // Switch core to compiled `dist/` exports.
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0","exports":{".":{"types":"./dist/index.d.ts","import":"./dist/index.js"}}}"#,
        )
        .unwrap();
        // Add aliased workspace:../ dependency in docs.
        std::fs::write(
            root.join("apps/docs/package.json"),
            r#"{"name":"@acme/docs","version":"1.0.0","dependencies":{"helper":"workspace:../../packages/core"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/docs/src/index.ts"),
            "import { add } from 'helper';\nexport const d = add(3, 4);\n",
        )
        .unwrap();
        // Add root-level source file importing core.
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        std::fs::write(
            root.join("scripts/release.ts"),
            "import { add } from '../packages/core/src/math';\nconsole.log(add(1, 1));\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");

        // 1. Compiled `dist/` exports + aliased dep + root importer all resolve.
        let file_report = compute_workspace_impact(&ws, root, "packages/core/src/math.ts").unwrap();
        assert!(
            file_report
                .direct_importers
                .iter()
                .any(|r| r.file == "scripts/release.ts"),
            "root-level importer must be found: {:#?}",
            file_report.direct_importers
        );
        assert!(
            file_report
                .transitive_importers
                .iter()
                .any(|r| r.file == "apps/web/src/app.ts"),
            "dist-exported package must still trace transitive importers: {:#?}",
            file_report.transitive_importers
        );
        assert!(
            file_report
                .transitive_importers
                .iter()
                .any(|r| r.file == "apps/docs/src/index.ts"),
            "workspace:../ aliased dep must trace transitive importers: {:#?}",
            file_report.transitive_importers
        );

        // 2. Parent directory target (`packages`) includes contained member `@acme/core`.
        let dir_report = compute_workspace_impact(&ws, root, "packages").unwrap();
        assert!(
            dir_report
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/core" && m.reason == "target"),
            "parent directory target must include contained members: {:#?}",
            dir_report.affected_members
        );
    }

    #[test]
    fn workspace_impact_rejects_paths_escaping_workspace_root_and_escapes_shell_quotes() {
        let dir = create_sample_workspace();
        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let err = compute_workspace_impact(&ws, dir.path(), "../../../etc/passwd").unwrap_err();
        assert!(
            err.to_string()
                .contains("outside the workspace or unreadable"),
            "unexpected error: {err}"
        );
        assert_eq!(
            shell_quote_simple("core';touch PWNED;echo '"),
            "'core'\\'';touch PWNED;echo '\\'''"
        );
    }

    #[test]
    fn impact_resolves_compiled_dist_alongside_types_blocks_null_exports_and_handles_bun_catalogs()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/types")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        // Bun-style `workspaces.catalog`
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "bun-cat-ws",
                "private": true,
                "workspaces": {
                    "packages": ["packages/*", "apps/*"],
                    "catalog": {
                        "core-alias": "workspace:@acme/core@*"
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "exports": {
                    ".": {
                        "types": "./types/index.d.ts",
                        "import": "./dist/start.js"
                    },
                    "./private": null
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/types/index.d.ts"),
            "export declare const start: number;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/start.ts"),
            "export const start = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/private.ts"),
            "export const hidden = 2;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"core-alias":"catalog:"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import { start } from 'core-alias';\nimport '@acme/core/private';\nexport const v = start;\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");

        // 1. Runtime `./dist/start.js` must still fall back to `./src/start.ts`
        //    even though `./types/index.d.ts` resolved, AND Bun `workspaces.catalog`
        //    must resolve `core-alias`.
        let report = compute_workspace_impact(&ws, root, "packages/core/src/start.ts").unwrap();
        assert!(
            report
                .direct_importers
                .iter()
                .any(|r| r.file == "apps/web/src/index.ts"),
            "expected compiled dist fallback + Bun catalog alias importer: {:#?}",
            report.direct_importers
        );

        // 2. Explicit `"./private": null` export must block fallback to `./src/private.ts`.
        let priv_report =
            compute_workspace_impact(&ws, root, "packages/core/src/private.ts").unwrap();
        assert!(
            priv_report.direct_importers.is_empty(),
            "explicit null export must not resolve to src/private.ts: {:#?}",
            priv_report.direct_importers
        );
    }

    #[test]
    fn impact_strips_negations_and_guards_flag_like_names_in_suggestions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/prune/src")).unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"flag-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const x = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/prune/package.json"),
            r#"{"name":"--prune","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/prune/src/index.ts"),
            "import { x } from '@acme/core';\nexport const y = x;\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".lpm/focus.json"),
            r#"{"version":1,"filters":["@acme/core","!--prune"]}"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = compute_workspace_impact(&ws, root, "packages/core/src/index.ts").unwrap();
        let warning = report
            .focus_warning
            .as_deref()
            .expect("expected focus_warning");
        assert!(
            !warning.contains("!--prune"),
            "focus expansion must strip `!` negations: {warning}"
        );
        assert!(
            warning.contains("lpm workspace focus -- "),
            "focus expansion must insert `--` before option-like names: {warning}"
        );
        assert!(
            report.recommended_verify.contains("--filter=--prune"),
            "recommended_verify must use `--filter=` for option-like names: {}",
            report.recommended_verify
        );
    }

    #[test]
    fn resolve_manifest_dep_handles_absolute_in_workspace_rejects_external_and_outward_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let core_dir = root.join("packages/core");
        let app_dir = root.join("apps/web");
        std::fs::create_dir_all(&core_dir).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();
        let ext_pkg = outside.path().join("ext");
        std::fs::create_dir_all(&ext_pkg).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&ext_pkg, app_dir.join("out_link")).unwrap();

        let mut member_by_dir: HashMap<&str, usize> = HashMap::new();
        member_by_dir.insert("packages/core", 0);
        member_by_dir.insert("apps/web", 1);
        let members_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        let catalogs: HashMap<String, HashMap<String, String>> = HashMap::new();

        // 1. Absolute path inside the workspace resolves to the target member.
        let abs_in = format!("file:{}", core_dir.display());
        assert_eq!(
            resolve_manifest_dep_to_member(
                &app_dir,
                &root,
                "core",
                &abs_in,
                &member_by_dir,
                &members_by_name,
                &catalogs,
            ),
            Some(0)
        );

        // 2. Absolute path outside the workspace must return None (never join to member_dir).
        let abs_out = format!("file:{}", ext_pkg.display());
        assert_eq!(
            resolve_manifest_dep_to_member(
                &app_dir,
                &root,
                "ext",
                &abs_out,
                &member_by_dir,
                &members_by_name,
                &catalogs,
            ),
            None
        );

        // 3. Relative symlink escaping the workspace must return None (never fall back to lexical).
        #[cfg(unix)]
        {
            assert_eq!(
                resolve_manifest_dep_to_member(
                    &app_dir,
                    &root,
                    "ext",
                    "link:./out_link",
                    &member_by_dir,
                    &members_by_name,
                    &catalogs,
                ),
                None
            );
            assert_eq!(
                resolve_manifest_dep_to_member(
                    &app_dir,
                    &root,
                    "ext",
                    "file:./out_link/unbuilt-dist",
                    &member_by_dir,
                    &members_by_name,
                    &catalogs,
                ),
                None
            );
        }

        // 4. Unbuilt relative subdirectory inside another member still resolves,
        //    including through an in-workspace symlink, while escaping via an
        //    in-workspace symlink to root + `..` fails closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&core_dir, app_dir.join("core_link")).unwrap();
            std::os::unix::fs::symlink(&root, app_dir.join("to_root")).unwrap();
            assert_eq!(
                resolve_manifest_dep_to_member(
                    &app_dir,
                    &root,
                    "core",
                    "file:./core_link/dist",
                    &member_by_dir,
                    &members_by_name,
                    &catalogs,
                ),
                Some(0)
            );
            assert_eq!(
                resolve_manifest_dep_to_member(
                    &app_dir,
                    &root,
                    "escape",
                    "file:./to_root/../../../packages/core/unbuilt",
                    &member_by_dir,
                    &members_by_name,
                    &catalogs,
                ),
                None
            );
        }
        assert_eq!(
            resolve_manifest_dep_to_member(
                &app_dir,
                &root,
                "core",
                "file:../../packages/core/dist",
                &member_by_dir,
                &members_by_name,
                &catalogs,
            ),
            Some(0)
        );
    }

    #[cfg(unix)]
    #[test]
    fn impact_attributes_member_dependencies_through_symlinked_build_output_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"sym-dist-ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/src/button.ts"),
            "export const Button = () => 'ok';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/package.json"),
            r#"{"name":"@acme/app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@ui/*":["../ui/dist/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import { Button } from '@ui/button';\nexport const x = Button;\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");

        // 1. Dangling in-workspace build output symlink (`packages/ui/dist -> ../../out/ui`).
        std::os::unix::fs::symlink("../../out/ui", root.join("packages/ui/dist")).unwrap();
        let report_dangling =
            compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_dangling
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "dangling in-workspace dist symlink must keep @acme/app impacted: {:#?}",
            report_dangling.affected_members
        );

        // 2. Built in-workspace build output symlink (`out/ui/button.js` exists).
        std::fs::create_dir_all(root.join("out/ui")).unwrap();
        std::fs::write(root.join("out/ui/button.js"), "export const Button = 1;\n").unwrap();
        let report_built =
            compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_built
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "built in-workspace dist symlink must keep @acme/app impacted: {:#?}",
            report_built.affected_members
        );

        // 3. Out-of-tree build output symlink (`packages/ui/dist -> <outside>/ui`).
        std::fs::remove_file(root.join("packages/ui/dist")).unwrap();
        let ext_out = outside.path().join("ui");
        std::fs::create_dir_all(&ext_out).unwrap();
        std::os::unix::fs::symlink(&ext_out, root.join("packages/ui/dist")).unwrap();
        let report_out = compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_out
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "out-of-tree dist symlink must still attribute @acme/app -> @acme/ui: {:#?}",
            report_out.affected_members
        );
    }

    #[cfg(unix)]
    #[test]
    fn impact_attributes_symlinked_dist_in_third_member_nested_children_and_confirmed_base_url() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/artifacts/dist/ui")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("out/baseui")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"attr-ws","private":true,"workspaces":["packages/*","packages/app/ui"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/src/button.ts"),
            "export const Button = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/artifacts/package.json"),
            r#"{"name":"@acme/artifacts","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/ui/package.json"),
            r#"{"name":"@acme/nested-ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/ui/src/card.ts"),
            "export const Card = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/package.json"),
            r#"{"name":"@acme/app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@ui/*":["../ui/dist/*"],"@nested/*":["./ui/dist/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@ui/button';\nimport '@nested/card';\n",
        )
        .unwrap();

        // 1. Symlinked output landing inside third member `@acme/artifacts/dist/ui`
        std::os::unix::fs::symlink("../artifacts/dist/ui", root.join("packages/ui/dist")).unwrap();
        // 2. Confirmed `baseUrl` import through symlinked dir `packages/ui/baseout -> ../../out/baseui`
        std::os::unix::fs::symlink("../../out/baseui", root.join("packages/ui/baseout")).unwrap();
        std::fs::write(
            root.join("out/baseui/button.js"),
            "export const Button = 1;\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");

        // Unbuilt inside third member still attributes `@acme/app -> @acme/ui`.
        let report_unbuilt =
            compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_unbuilt
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "symlinked dist inside third member (unbuilt) must attribute @acme/app: {:#?}",
            report_unbuilt.affected_members
        );

        // Built inside third member (both unindexed `dist/` and scanned `src/`).
        std::fs::write(
            root.join("packages/artifacts/dist/ui/button.js"),
            "export const Button = 1;\n",
        )
        .unwrap();
        let report_built =
            compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_built
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "symlinked dist inside third member (built) must attribute @acme/app: {:#?}",
            report_built.affected_members
        );

        // Scanned source directory inside third member (`packages/ui/lib -> ../artifacts/src/ui`)
        // exercises the matched-file branch alongside the unmatched-file branch above.
        std::fs::create_dir_all(root.join("packages/artifacts/src/ui")).unwrap();
        std::fs::write(
            root.join("packages/artifacts/src/ui/widget.ts"),
            "export const Widget = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/artifacts/src/other.ts"),
            "export const Other = 1;\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../artifacts/src/ui", root.join("packages/ui/lib")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@ui-lib/*":["../ui/lib/*"],"@nested/*":["./ui/dist/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@ui-lib/widget';\nimport '@nested/card';\n",
        )
        .unwrap();
        let report_scanned_third =
            compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_scanned_third
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "symlinked lib pointing to scanned third-member file must attribute @acme/app: {:#?}",
            report_scanned_third.affected_members
        );
        let report_canonical_third =
            compute_workspace_impact(&ws, root, "packages/artifacts/src/other.ts").unwrap();
        assert!(
            report_canonical_third
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app" && m.reason == "ast_dependent"),
            "canonical third-member target must also attribute @acme/app as ast_dependent: {:#?}",
            report_canonical_third.affected_members
        );

        // Nested child member `@acme/nested-ui` attributes parent `@acme/app`.
        let report_nested =
            compute_workspace_impact(&ws, root, "packages/app/ui/src/card.ts").unwrap();
        assert!(
            report_nested
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "nested child member imported by parent must attribute @acme/app: {:#?}",
            report_nested.affected_members
        );

        // Confirmed `baseUrl`-only import (without `@ui/*` paths) through symlinked output dir
        // must still attribute `@acme/app -> @acme/ui`.
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"../.."}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import 'packages/ui/baseout/button';\n",
        )
        .unwrap();
        let report_bu = compute_workspace_impact(&ws, root, "packages/ui/src/button.ts").unwrap();
        assert!(
            report_bu
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "confirmed baseUrl import through symlinked output dir must attribute @acme/app: {:#?}",
            report_bu.affected_members
        );
    }

    #[cfg(unix)]
    #[test]
    fn impact_does_not_misattribute_direct_imports_or_unnormalized_escaping_targets() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"no-fp-ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/src/btn.ts"),
            "export const Btn = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shared/package.json"),
            r#"{"name":"@acme/shared","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shared/tsconfig.base.json"),
            r#"{"compilerOptions":{}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shared/src/util.ts"),
            "export const U = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/package.json"),
            r#"{"name":"@acme/app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared", root.join("packages/ui/cfg_link")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"../ui/cfg_link/tsconfig.base.json","compilerOptions":{"paths":{"@ext/*":["packages/ui/../../../../../outside/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import { U } from '../../shared/src/util';\nimport '@ext/foo';\nexport const x = U;\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = compute_workspace_impact(&ws, root, "packages/ui/src/btn.ts").unwrap();
        assert!(
            !report
                .affected_members
                .iter()
                .any(|m| m.name == "@acme/app"),
            "direct import and escaping raw target must not falsely blame @acme/app on @acme/ui: {:#?}",
            report.affected_members
        );
    }
}
