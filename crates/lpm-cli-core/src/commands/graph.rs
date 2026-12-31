use crate::graph_render::{self, DepGraph};
use crate::install_ui;
use crate::overrides_state;
use lpm_common::{LpmError, sanitize_terminal_inline};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::io::{BufWriter, Write};
use std::path::Path;

/// How `lpm graph` renders the dependency graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum GraphFormat {
    Tree,
    Dot,
    Mermaid,
    Json,
    Stats,
    Html,
}

impl GraphFormat {
    /// The name `--format` takes for this format.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Dot => "dot",
            Self::Mermaid => "mermaid",
            Self::Json => "json",
            Self::Stats => "stats",
            Self::Html => "html",
        }
    }
}

/// Run the `lpm graph` command without evaluating an async `--query` selector.
#[allow(clippy::too_many_arguments)]
pub fn run_local_sync(
    project_dir: &Path,
    package: Option<&str>,
    why: Option<&str>,
    why_path_limit: Option<usize>,
    format: GraphFormat,
    max_depth: Option<usize>,
    filter: Option<&str>,
    prod_only: bool,
    dev_only: bool,
    json_output: bool,
    no_open: bool,
) -> Result<(), LpmError> {
    if no_open && format != GraphFormat::Html && !json_output {
        install_ui::warn(
            "--no-open has no effect without `--format html` (other formats write to stdout).",
        );
    }

    let format = if json_output {
        GraphFormat::Json
    } else {
        format
    };
    let loaded = load_selected_lockfile(project_dir)?;
    run_with_loaded_lockfile(
        &loaded,
        package,
        why,
        why_path_limit,
        format,
        max_depth,
        filter,
        None,
        prod_only,
        dev_only,
        json_output,
        no_open,
    )
}

/// Run the `lpm graph` command.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package: Option<&str>,
    why: Option<&str>,
    why_path_limit: Option<usize>,
    format: GraphFormat,
    max_depth: Option<usize>,
    filter: Option<&str>,
    query: Option<&crate::commands::query::QuerySelector>,
    prod_only: bool,
    dev_only: bool,
    json_output: bool,
    no_open: bool,
) -> Result<(), LpmError> {
    if query.is_none() {
        return run_local_sync(
            project_dir,
            package,
            why,
            why_path_limit,
            format,
            max_depth,
            filter,
            prod_only,
            dev_only,
            json_output,
            no_open,
        );
    }

    if no_open && format != GraphFormat::Html && !json_output {
        install_ui::warn(
            "--no-open has no effect without `--format html` (other formats write to stdout).",
        );
    }

    let format = if json_output {
        GraphFormat::Json
    } else {
        format
    };
    let loaded = load_selected_lockfile(project_dir)?;
    let project_dir = loaded.selected_project_dir.as_path();

    // Evaluate `--query` before building/pruning the graph so undecided or
    // failing selectors abort immediately without graph construction work.
    let query_match_set = match query {
        Some(selector) => {
            let evaluation = crate::commands::query::evaluate_project_query_with_inventory(
                client,
                project_dir,
                selector,
                crate::commands::query::QueryEvalOptions {
                    keep_omitted_rows: true,
                    populate_lpm_dependencies: false,
                    include_workspace_members: loaded.importer_set.covers_workspace(),
                },
            )
            .await?;
            evaluation.match_set.require_decided()?;
            Some(evaluation.match_set)
        }
        None => None,
    };

    run_with_loaded_lockfile(
        &loaded,
        package,
        why,
        why_path_limit,
        format,
        max_depth,
        filter,
        query_match_set.as_ref(),
        prod_only,
        dev_only,
        json_output,
        no_open,
    )
}

struct LoadedGraphLockfile {
    selected_project_dir: std::path::PathBuf,
    importer_set: lpm_lockfile::ImporterSet,
}

fn load_selected_lockfile(project_dir: &Path) -> Result<LoadedGraphLockfile, LpmError> {
    let importer_set = lpm_lockfile::ImporterSet::read(
        project_dir,
        lpm_lockfile::ImporterScope::SelectedOrAllAtRoot,
    )
    .map_err(|e| {
        LpmError::Lockfile(format!(
            "no usable lpm.lock found. Run `lpm install` first: {e}"
        ))
    })?;
    let selected_project_dir = importer_set.selected_dir();
    Ok(LoadedGraphLockfile {
        selected_project_dir,
        importer_set,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_with_loaded_lockfile(
    loaded: &LoadedGraphLockfile,
    package: Option<&str>,
    why: Option<&str>,
    why_path_limit: Option<usize>,
    format: GraphFormat,
    max_depth: Option<usize>,
    filter: Option<&str>,
    query_match_set: Option<&crate::commands::query::QueryMatchSet>,
    prod_only: bool,
    dev_only: bool,
    json_output: bool,
    no_open: bool,
) -> Result<(), LpmError> {
    let project_dir = loaded.selected_project_dir.as_path();
    // Read package.json once, reuse for both direct deps and root name
    let pkg_json_path = project_dir.join("package.json");
    let pkg_json: Option<serde_json::Map<String, serde_json::Value>> =
        match lpm_common::read_text_regular_file_capped_with_metadata(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok((content, _)) => Some(
                serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|e| {
                    LpmError::PackageJson(format!("failed to parse package.json: {e}"))
                })?,
            ),
            Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
            Err(error) => {
                return Err(LpmError::PackageJson(format!(
                    "failed to read package.json: {error}"
                )));
            }
        };

    // Get root package name from the already-parsed package.json
    let root_name = if let Some(ref pkg) = pkg_json {
        let name = pkg
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("project");
        let version = pkg
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0");
        format!("{name}@{version}")
    } else {
        "project@0.0.0".to_string()
    };

    let (lockfile, mut graph) = build_project_or_workspace_graph(
        loaded,
        pkg_json.as_ref(),
        &root_name,
        prod_only,
        dev_only,
    )?;
    let mut mutated = false;
    let mut depths_dirty = false;

    // When filtering by --prod or --dev, prune transitive deps that are no longer reachable
    if prod_only || dev_only {
        prune_unreachable_nodes(&mut graph);
        mutated = true;

        // Check for empty result after pruning without recomputing full stats yet.
        if graph.nodes.values().all(|node| node.is_root) {
            let dep_type = if prod_only { "production" } else { "dev" };
            install_ui::warn_untrusted(&format!("No {dep_type} dependencies found"));
        }
    }

    // If a specific package was requested, filter the graph to its subtree
    if let Some(pkg_name) = package {
        match find_package_key(&graph, pkg_name) {
            Ok(Some(key)) => {
                restrict_to_subtree_nodes(&mut graph, &key);
                mutated = true;
                depths_dirty = false;
            }
            Ok(None) => {
                return Err(LpmError::NotFound(format!(
                    "package '{pkg_name}' is not in your dependency tree."
                )));
            }
            Err(choices) => {
                return Err(LpmError::Ambiguous(format!(
                    "package selector '{pkg_name}' matches multiple dependency contexts. Use one exact key: {}",
                    choices.join(", ")
                )));
            }
        }
    }

    // Apply --filter at the graph level so ALL renderers see the filtered graph
    if let Some(f) = filter {
        graph_render::filter_graph(&mut graph, f);
        mutated = true;
        depths_dirty = true;
    }

    // Apply --query at the graph level so ALL renderers see the filtered graph
    if let Some(match_set) = query_match_set {
        graph_render::filter_graph_matching(&mut graph, |_key, node| {
            node.lockfile_index
                .and_then(|idx| lockfile.packages.get(idx))
                .is_some_and(|lp| match_set.matches_locked_package(lp))
        });
        mutated = true;
        depths_dirty = true;
    }

    // Apply --depth at the graph level so every renderer (tree, dot,
    // mermaid, json, stats, html) honors the same truncated set. Done
    // after subtree restriction and filter so depth is measured against
    // whatever ended up rooted at depth 0.
    if let Some(max) = max_depth {
        graph_render::prune_to_depth(&mut graph, max);
        mutated = true;
        depths_dirty = false;
    }

    // Recompute depths, duplicates, and summary stats at most once after all
    // graph mutations (`--why` never reads `graph.stats`).
    if mutated && why.is_none() {
        if depths_dirty {
            graph_render::recompute_stats(&mut graph);
        } else {
            graph_render::recompute_stats_with_fresh_depths(&mut graph);
        }
    }

    // load the persisted override apply trace
    // (if any) so `--why` and the JSON output can decorate paths with
    // the override that touched the package. The state file lives at
    // `<project_dir>/.lpm/overrides-state.json` and is written by
    // `lpm install` after every fresh resolution. A missing state file
    // (no overrides ever applied) is the silent default.
    let overrides_state = overrides_state::read_state(project_dir);

    // same pattern for the patch apply trace.
    // The state file lives at `<project_dir>/.lpm/patch-state.json`.
    let patch_state = crate::patch_state::read_state(project_dir);

    // Handle --why
    if let Some(target) = why {
        let stdout = std::io::stdout();
        let mut output = BufWriter::with_capacity(64 * 1024, stdout.lock());
        if format == GraphFormat::Json {
            graph_render::write_why_json(
                &mut output,
                &graph,
                target,
                why_path_limit,
                overrides_state.as_ref(),
                patch_state.as_ref(),
            )
            .map_err(|e| {
                crate::output::stdout_json_error(e, "failed to serialize graph why JSON")
            })?;
        } else {
            graph_render::write_why(
                &mut output,
                &graph,
                target,
                why_path_limit,
                overrides_state.as_ref(),
                patch_state.as_ref(),
            )
            .map_err(|e| io_output_error("failed to write graph why output", &e))?;
        }
        output
            .flush()
            .map_err(|e| io_output_error("failed to write graph why output", &e))?;
        return Ok(());
    }

    // Render based on format. `--filter` and `--depth` were already
    // applied above as graph-level mutations, so every renderer below
    // receives the same pruned graph.
    match format {
        GraphFormat::Tree => {
            let use_color = std::io::IsTerminal::is_terminal(&std::io::stdout())
                && lpm_common::color::enabled();
            let stdout = std::io::stdout();
            let mut output = BufWriter::with_capacity(64 * 1024, stdout.lock());
            graph_render::write_tree(&mut output, &graph, use_color)
                .and_then(|()| output.flush())
                .map_err(|e| io_output_error("failed to write graph tree", &e))?;
            drop(output);
            if !json_output {
                match max_depth {
                    Some(depth) => {
                        install_ui::done_untrusted(&format!(
                            "Rendered dependency tree (depth {depth})"
                        ));
                    }
                    None => install_ui::done("Rendered dependency tree"),
                }
            }
        }
        GraphFormat::Dot => {
            let stdout = std::io::stdout();
            let mut output = BufWriter::with_capacity(64 * 1024, stdout.lock());
            graph_render::write_dot(&mut output, &graph)
                .and_then(|()| output.flush())
                .map_err(|e| io_output_error("failed to write graph DOT", &e))?;
        }
        GraphFormat::Mermaid => {
            let stdout = std::io::stdout();
            let mut output = BufWriter::with_capacity(64 * 1024, stdout.lock());
            graph_render::write_mermaid(&mut output, &graph)
                .and_then(|()| output.flush())
                .map_err(|e| io_output_error("failed to write graph Mermaid", &e))?;
        }
        GraphFormat::Json => {
            let stdout = std::io::stdout();
            let mut output = BufWriter::with_capacity(64 * 1024, stdout.lock());
            graph_render::write_json(&mut output, &graph).map_err(|e| {
                crate::output::stdout_json_error(e, "failed to serialize graph JSON")
            })?;
            output
                .flush()
                .map_err(|e| io_output_error("failed to write graph JSON", &e))?;
        }
        GraphFormat::Stats => {
            print!("{}", graph_render::render_stats(&graph));
        }
        GraphFormat::Html => {
            let output_directory = open_graph_output_directory(project_dir)?;
            let out_dir = project_dir.join(".lpm");
            let out_path = out_dir.join("graph.html");
            lpm_common::write_file_atomic_in_dir_with(
                &output_directory,
                OsStr::new("graph.html"),
                |file| write_html_buffered(file, &graph),
            )?;
            let html_size = output_directory
                .metadata("graph.html")
                .map_err(LpmError::Io)?
                .len();

            install_ui::done_line(crate::install_ui::terminal_line!(
                "Generated {} ({})",
                out_path.display().to_string(),
                lpm_common::format_bytes(html_size),
            ));

            // Open in browser unless suppressed (headless / CI).
            if !no_open && lpm_common::browser::open(&out_path).is_err() && !json_output {
                install_ui::warn("Could not open browser automatically");
                println!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "  Open this file manually: {}",
                        out_path.display().to_string()
                    )
                );
            }
        }
    }

    Ok(())
}

/// Write graph HTML through a 64 KiB buffer and explicitly flush before the
/// atomic temp file is committed so a flush error aborts replacement.
fn write_html_buffered<W: Write>(writer: W, graph: &DepGraph) -> Result<(), LpmError> {
    let mut output = BufWriter::with_capacity(64 * 1024, writer);
    graph_render::write_html(&mut output, graph)
        .map_err(|error| crate::output::json_output_error(error, "failed to render graph HTML"))?;
    output.flush().map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to render graph HTML: {error}"),
        ))
    })
}

/// A failure writing the graph to stdout: `action` names what was being written.
fn io_output_error(action: &str, error: &std::io::Error) -> LpmError {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        return LpmError::StdoutBrokenPipe;
    }
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!("{action}: {error}"),
    ))
}

fn open_graph_output_directory(project_dir: &Path) -> Result<cap_std::fs::Dir, LpmError> {
    let project_root =
        cap_std::fs::Dir::open_ambient_dir(project_dir, cap_std::ambient_authority()).map_err(
            |error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to open project directory {}: {error}",
                        project_dir.display()
                    ),
                ))
            },
        )?;
    lpm_common::ensure_project_state_dir_in(&project_root, project_dir).map_err(LpmError::Io)
}

fn direct_deps_from_manifest(
    pkg: &serde_json::Map<String, serde_json::Value>,
    prod_only: bool,
    dev_only: bool,
) -> HashSet<String> {
    let mut deps = HashSet::new();
    if !dev_only && let Some(d) = pkg.get("dependencies").and_then(|d| d.as_object()) {
        for key in d.keys() {
            deps.insert(key.clone());
        }
    }
    if !dev_only && let Some(d) = pkg.get("optionalDependencies").and_then(|d| d.as_object()) {
        for key in d.keys() {
            deps.insert(key.clone());
        }
    }
    if !prod_only && let Some(d) = pkg.get("devDependencies").and_then(|d| d.as_object()) {
        for key in d.keys() {
            deps.insert(key.clone());
        }
    }
    deps
}

fn direct_dep_specs_from_package_json(
    pkg: &lpm_workspace::PackageJson,
    prod_only: bool,
    dev_only: bool,
) -> Vec<(&str, &str)> {
    let mut specs = Vec::new();
    if !dev_only {
        for (name, spec) in &pkg.dependencies {
            specs.push((name.as_str(), spec.as_str()));
        }
        for (name, spec) in &pkg.optional_dependencies {
            specs.push((name.as_str(), spec.as_str()));
        }
    }
    if !prod_only {
        for (name, spec) in &pkg.dev_dependencies {
            specs.push((name.as_str(), spec.as_str()));
        }
    }
    specs
}

fn resolve_workspace_member_target<'a>(
    local: &'a str,
    spec: &'a str,
    members_by_name: &'a HashMap<String, (String, &'a lpm_workspace::WorkspaceMember)>,
) -> Option<(&'a str, &'a lpm_workspace::WorkspaceMember)> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix("workspace:") {
        let target_name = if let Some((pkg_part, _range_part)) = rest.rsplit_once('@')
            && !pkg_part.is_empty()
            && !rest.starts_with('^')
            && !rest.starts_with('~')
            && !rest.starts_with('*')
        {
            pkg_part
        } else {
            local
        };
        let (imp, member) = members_by_name.get(target_name)?;
        return Some((imp.as_str(), *member));
    }
    if let Some(rest) = trimmed.strip_prefix("npm:")
        && let Some((pkg_name, range)) = rest.rsplit_once('@')
        && !pkg_name.is_empty()
    {
        if range.starts_with("workspace:") {
            let (imp, member) = members_by_name.get(pkg_name)?;
            return Some((imp.as_str(), *member));
        }
        let (imp, member) = members_by_name.get(pkg_name)?;
        if range_matches_workspace_member(range, member.package.workspace_version()) {
            return Some((imp.as_str(), *member));
        }
        return None;
    }
    let (imp, member) = members_by_name.get(local)?;
    if range_matches_workspace_member(trimmed, member.package.workspace_version()) {
        return Some((imp.as_str(), *member));
    }
    None
}

fn range_matches_workspace_member(range_str: &str, member_version: &str) -> bool {
    let range_str = range_str.trim();
    if range_str == "*" || range_str == "latest" {
        return true;
    }
    let Ok(range) = lpm_resolver::NpmRange::parse(range_str) else {
        return false;
    };
    let Ok(version) = lpm_resolver::NpmVersion::parse(member_version) else {
        return false;
    };
    range.satisfies(&version)
}

fn build_project_or_workspace_graph(
    loaded: &LoadedGraphLockfile,
    pkg_json: Option<&serde_json::Map<String, serde_json::Value>>,
    root_name: &str,
    prod_only: bool,
    dev_only: bool,
) -> Result<(lpm_lockfile::Lockfile, DepGraph), LpmError> {
    let workspace = lpm_workspace::discover_workspace(&loaded.selected_project_dir)
        .ok()
        .flatten();
    let ws_members_by_name: HashMap<String, (String, &lpm_workspace::WorkspaceMember)> = workspace
        .as_ref()
        .map(|ws| {
            ws.members
                .iter()
                .filter_map(|member| {
                    let importer = crate::commands::licenses::workspace_member_importer_key(
                        &ws.root,
                        &member.path,
                    )?;
                    let name = member.package.name.clone()?;
                    Some((name, (importer, member)))
                })
                .collect()
        })
        .unwrap_or_default();
    let ws_members_by_importer: HashMap<String, &lpm_workspace::WorkspaceMember> =
        ws_members_by_name
            .values()
            .map(|(importer, member)| (importer.clone(), *member))
            .collect();

    // Determine reachable workspace members (cycle-guarded BFS) when inside a
    // member, or all workspace members when at the workspace root.
    let mut reachable_member_importers: Vec<String> = Vec::new();
    let mut member_ws_edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut root_ws_edges: Vec<String> = Vec::new();

    if loaded.importer_set.covers_workspace() {
        let mut seen = HashSet::new();
        for importer in loaded.importer_set.importers() {
            if importer != "." && seen.insert(importer.clone()) {
                reachable_member_importers.push(importer.clone());
            }
        }
        if let Some(ws) = workspace.as_ref() {
            for member in &ws.members {
                if let Some(imp) =
                    crate::commands::licenses::workspace_member_importer_key(&ws.root, &member.path)
                    && seen.insert(imp.clone())
                {
                    reachable_member_importers.push(imp);
                }
            }
        }
        reachable_member_importers.sort();
        for imp in &reachable_member_importers {
            if let Some(member) = ws_members_by_importer.get(imp) {
                let mut edges = Vec::new();
                for (local, spec) in
                    direct_dep_specs_from_package_json(&member.package, prod_only, dev_only)
                {
                    if let Some((target_imp, _)) =
                        resolve_workspace_member_target(local, spec, &ws_members_by_name)
                        && target_imp != imp
                    {
                        edges.push(target_imp.to_string());
                    }
                }
                edges.sort();
                edges.dedup();
                member_ws_edges.insert(imp.clone(), edges);
            }
        }
        root_ws_edges = reachable_member_importers.clone();
    } else if let Some(ws) = workspace.as_ref()
        && let Some(selected_member) = ws
            .members
            .iter()
            .find(|m| lpm_workspace::is_same_directory(&m.path, &loaded.selected_project_dir))
    {
        let selected_imp = loaded.importer_set.selected_importer().to_string();
        let mut visited: HashSet<String> = HashSet::from([selected_imp]);
        let mut queue: VecDeque<(String, &lpm_workspace::WorkspaceMember)> = VecDeque::new();
        for (local, spec) in
            direct_dep_specs_from_package_json(&selected_member.package, prod_only, dev_only)
        {
            if let Some((target_imp, target_member)) =
                resolve_workspace_member_target(local, spec, &ws_members_by_name)
            {
                root_ws_edges.push(target_imp.to_string());
                if visited.insert(target_imp.to_string()) {
                    reachable_member_importers.push(target_imp.to_string());
                    queue.push_back((target_imp.to_string(), target_member));
                }
            }
        }
        root_ws_edges.sort();
        root_ws_edges.dedup();
        while let Some((cur_imp, cur_member)) = queue.pop_front() {
            let mut edges = Vec::new();
            // Transitive workspace siblings contribute only their runtime
            // dependencies — never their devDependencies.
            for (local, spec) in
                direct_dep_specs_from_package_json(&cur_member.package, true, false)
            {
                if let Some((target_imp, target_member)) =
                    resolve_workspace_member_target(local, spec, &ws_members_by_name)
                {
                    edges.push(target_imp.to_string());
                    if visited.insert(target_imp.to_string()) {
                        reachable_member_importers.push(target_imp.to_string());
                        queue.push_back((target_imp.to_string(), target_member));
                    }
                }
            }
            edges.sort();
            edges.dedup();
            member_ws_edges.insert(cur_imp, edges);
        }
    }

    if !loaded.importer_set.covers_workspace() && reachable_member_importers.is_empty() {
        let lockfile = loaded
            .importer_set
            .project(loaded.importer_set.selected_importer())
            .map_err(|e| {
                LpmError::Lockfile(format!(
                    "no usable lpm.lock found. Run `lpm install` first: {e}"
                ))
            })?;
        let direct_deps = match pkg_json {
            Some(pkg) => direct_deps_from_manifest(pkg, prod_only, dev_only),
            None => lockfile.packages.iter().map(|p| p.name.clone()).collect(),
        };
        let graph = build_graph(&lockfile, &direct_deps, root_name, pkg_json.is_some())?;
        return Ok((lockfile, graph));
    }

    // Merge directly from the borrowed workspace importer set when covering the
    // whole workspace, avoiding a deep clone of the full workspace lockfile.
    let owned_filtered_set = if loaded.importer_set.covers_workspace() {
        None
    } else {
        let full = loaded.importer_set.full_lockfile().clone();
        let mut set = lpm_lockfile::ImporterSet::from_validated(
            loaded.importer_set.lockfile_path().to_path_buf(),
            ".".to_string(),
            full,
            lpm_lockfile::ImporterScope::SelectedOrAllAtRoot,
        );
        let mut keep: HashSet<String> =
            HashSet::from([loaded.importer_set.selected_importer().to_string()]);
        keep.extend(reachable_member_importers.iter().cloned());
        set.retain_importers(|imp| keep.contains(imp));
        (!set.importers().is_empty()).then_some(set)
    };
    let effective_set = owned_filtered_set.as_ref().unwrap_or(&loaded.importer_set);

    let mut merged = effective_set.merge().map_err(|e| {
        LpmError::Lockfile(format!(
            "failed to merge workspace lockfile {}: {e}",
            loaded.importer_set.lockfile_path().display()
        ))
    })?;
    merged.members.clear();
    let lockfile = std::sync::Arc::unwrap_or_clone(merged.lockfile);
    let packages = &lockfile.packages;
    let indexes = super::manifest_metadata::graph::PackageIndexes::new(packages);
    let exact =
        lockfile.metadata.lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let adjacency = if exact {
        super::manifest_metadata::graph::package_adjacency(packages, &indexes)
    } else {
        let mut adjacency = Vec::with_capacity(packages.len());
        for package in packages {
            let mut children = Vec::new();
            for peers in [false, true] {
                let targets = super::manifest_metadata::graph::unique_package_targets_for_kind(
                    package, &indexes, peers,
                )
                .map_err(|local| {
                    LpmError::Lockfile(format!(
                        "legacy lockfile has an ambiguous target for {}@{} dependency {}. Run `lpm install` online to record exact package instances",
                        sanitize_terminal_inline(&package.name),
                        sanitize_terminal_inline(&package.version),
                        sanitize_terminal_inline(local)
                    ))
                })?;
                children.extend(targets.into_iter().map(|(_, index)| index));
            }
            children.sort_unstable();
            children.dedup();
            adjacency.push(children);
        }
        adjacency
    };

    let selected_imp = loaded.importer_set.selected_importer();
    let root_matches_filter = |scope: lpm_lockfile::MergedRootScope| {
        if prod_only {
            scope != lpm_lockfile::MergedRootScope::Dev
        } else if dev_only {
            scope == lpm_lockfile::MergedRootScope::Dev
        } else {
            true
        }
    };

    let mut direct_indices: HashSet<usize> = HashSet::new();
    let mut member_direct_indices: HashMap<String, Vec<usize>> = HashMap::new();
    for root in &merged.roots {
        if root.importer == selected_imp {
            if !root_matches_filter(root.scope) {
                continue;
            }
            direct_indices.insert(root.package_index);
        } else if ws_members_by_importer.contains_key(&root.importer) {
            // When running inside a member, reachable sibling members only
            // contribute their runtime dependencies (never devDependencies).
            if !loaded.importer_set.covers_workspace()
                && root.scope == lpm_lockfile::MergedRootScope::Dev
            {
                continue;
            }
            if loaded.importer_set.covers_workspace() && !root_matches_filter(root.scope) {
                continue;
            }
            member_direct_indices
                .entry(root.importer.clone())
                .or_default()
                .push(root.package_index);
        } else {
            if !root_matches_filter(root.scope) {
                continue;
            }
            // Importer present in lockfile without a workspace manifest entry:
            // attach directly to the synthetic root so nothing is dropped.
            direct_indices.insert(root.package_index);
        }
    }

    let mut graph =
        DepGraph::from_indexed_packages(packages, &direct_indices, &adjacency, root_name);

    // Build index -> node key lookup in one O(N) pass over graph nodes.
    let mut pkg_key_by_index: Vec<Option<String>> = vec![None; packages.len()];
    for (key, node) in &graph.nodes {
        if let Some(idx) = node.lockfile_index
            && idx < pkg_key_by_index.len()
        {
            pkg_key_by_index[idx] = Some(key.clone());
        }
    }

    // Assign stable keys to reachable workspace member nodes.
    let mut ws_node_keys: HashMap<String, String> = HashMap::new();
    for imp in &reachable_member_importers {
        let Some(member) = ws_members_by_importer.get(imp) else {
            continue;
        };
        let version = member.package.version.as_deref().unwrap_or("0.0.0");
        let name = member.package.name.as_deref().unwrap_or(imp.as_str());
        let base = format!("{name}@{version}");
        let key = if graph.nodes.contains_key(&base)
            || ws_node_keys.values().any(|existing| existing == &base)
        {
            format!("{base}#workspace:{imp}")
        } else {
            base
        };
        ws_node_keys.insert(imp.clone(), key);
    }

    let root_ws_set: HashSet<&str> = root_ws_edges.iter().map(String::as_str).collect();
    for imp in &reachable_member_importers {
        let Some(member) = ws_members_by_importer.get(imp) else {
            continue;
        };
        let Some(node_key) = ws_node_keys.get(imp).cloned() else {
            continue;
        };
        let mut deps = Vec::new();
        if let Some(ext_indices) = member_direct_indices.get(imp) {
            for &idx in ext_indices {
                if let Some(pkg_key) = pkg_key_by_index[idx].as_ref() {
                    deps.push(pkg_key.clone());
                }
            }
        }
        if let Some(ws_targets) = member_ws_edges.get(imp) {
            for target_imp in ws_targets {
                if let Some(target_key) = ws_node_keys.get(target_imp) {
                    deps.push(target_key.clone());
                }
            }
        }
        deps.sort_unstable();
        deps.dedup();
        let version = member
            .package
            .version
            .as_deref()
            .unwrap_or("0.0.0")
            .to_string();
        let name = member.package.name.clone().unwrap_or_else(|| imp.clone());
        graph.add_workspace_node(
            node_key,
            name,
            version,
            root_ws_set.contains(imp.as_str()),
            deps,
        );
    }

    if let Some(root_key) = graph.roots.first().cloned()
        && let Some(root_node) = graph.nodes.get_mut(&root_key)
    {
        for imp in &root_ws_edges {
            if let Some(ws_key) = ws_node_keys.get(imp) {
                root_node.dependencies.push(ws_key.clone());
            }
        }
        root_node.dependencies.sort_unstable();
        root_node.dependencies.dedup();
    }

    graph_render::recompute_stats(&mut graph);
    Ok((lockfile, graph))
}

fn build_graph(
    lockfile: &lpm_lockfile::Lockfile,
    direct_deps: &HashSet<String>,
    root_name: &str,
    has_package_manifest: bool,
) -> Result<DepGraph, LpmError> {
    use super::manifest_metadata::graph::{
        PackageIndexes, package_adjacency, unique_package_targets_for_kind,
    };
    let packages = &lockfile.packages;
    let indexes = PackageIndexes::new(packages);
    let exact =
        lockfile.metadata.lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let adjacency = if exact {
        package_adjacency(packages, &indexes)
    } else {
        let mut adjacency = Vec::with_capacity(packages.len());
        for package in packages {
            let mut children = Vec::new();
            for peers in [false, true] {
                let targets = unique_package_targets_for_kind(package, &indexes, peers).map_err(|local| {
                    LpmError::Lockfile(format!(
                        "legacy lockfile has an ambiguous target for {}@{} dependency {}. Run `lpm install` online to record exact package instances",
                        sanitize_terminal_inline(&package.name), sanitize_terminal_inline(&package.version), sanitize_terminal_inline(local)
                    ))
                })?;
                children.extend(targets.into_iter().map(|(_, index)| index));
            }
            children.sort_unstable();
            children.dedup();
            adjacency.push(children);
        }
        adjacency
    };
    let direct_indices = if !has_package_manifest {
        (0..packages.len()).collect()
    } else {
        let roots = crate::npm_public_source::LockfileRootIndex::new(Some(lockfile));
        let mut selected_instances = HashSet::new();
        let mut selected_packages = HashSet::new();
        let mut legacy_names = HashSet::new();
        for local in direct_deps {
            if let Some(resolution) = lockfile.root_resolutions.get(local) {
                let package = roots.root_package(local, &resolution.package).ok_or_else(|| LpmError::Lockfile(format!(
                    "lockfile root {} does not identify one package. Run `lpm install` online to record exact package instances",
                    sanitize_terminal_inline(local)
                )))?;
                if let Some(id) = package.instance_id {
                    selected_instances.insert(id);
                } else {
                    selected_packages.insert(package.package_key());
                }
            } else if lockfile.metadata.lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS
            {
                legacy_names.insert(lockfile.root_aliases.get(local).unwrap_or(local).as_str());
            }
        }
        packages
            .iter()
            .enumerate()
            .filter_map(|(index, package)| {
                (package
                    .instance_id
                    .is_some_and(|id| selected_instances.contains(&id))
                    || (!exact
                        && (selected_packages.contains(&package.package_key())
                            || legacy_names.contains(package.name.as_str()))))
                .then_some(index)
            })
            .collect()
    };
    Ok(DepGraph::from_indexed_packages(
        packages,
        &direct_indices,
        &adjacency,
        root_name,
    ))
}

/// Find a package key in the graph by name (with or without version).
/// Matches "express" or "express@4.22.1" and resolves ties deterministically.
fn find_package_key(graph: &DepGraph, query: &str) -> Result<Option<String>, Vec<String>> {
    if graph.nodes.get(query).is_some_and(|node| !node.is_root) {
        return Ok(Some(query.to_string()));
    }

    let coordinate = query
        .rsplit_once('@')
        .filter(|(name, version)| !name.is_empty() && !version.is_empty());
    let mut matches: Vec<(&String, &graph_render::DepNode)> = graph
        .nodes
        .iter()
        .filter(|(_, node)| {
            !node.is_root
                && coordinate.map_or_else(
                    || node.name == query,
                    |(name, version)| node.name == name && node.version == version,
                )
        })
        .collect();
    matches.sort_unstable_by(|(left_key, left), (right_key, right)| {
        left.depth
            .cmp(&right.depth)
            .then_with(|| left_key.cmp(right_key))
    });
    if coordinate.is_some() && matches.len() > 1 {
        return Err(matches.into_iter().map(|(key, _)| key.clone()).collect());
    }
    Ok(matches.first().map(|(key, _)| (*key).clone()))
}

/// Restrict the graph to only the subtree rooted at the given key without
/// recomputing summary stats yet.
fn restrict_to_subtree_nodes(graph: &mut DepGraph, subtree_root: &str) {
    let old_nodes = std::mem::take(&mut graph.nodes);
    let mut keys = Vec::with_capacity(old_nodes.len());
    let mut vals = Vec::with_capacity(old_nodes.len());
    for (k, v) in old_nodes {
        keys.push(k);
        vals.push(v);
    }
    let keep = {
        let idx_by_key: HashMap<&str, usize> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), i))
            .collect();
        let mut keep = vec![false; keys.len()];
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        if let Some(&root_idx) = idx_by_key.get(subtree_root) {
            keep[root_idx] = true;
            queue.push_back((root_idx, 0));
        }
        while let Some((idx, depth)) = queue.pop_front() {
            vals[idx].depth = depth;
            let next_depth = depth + 1;
            for dep_key in &vals[idx].dependencies {
                if let Some(&dep_idx) = idx_by_key.get(dep_key.as_str())
                    && !keep[dep_idx]
                {
                    keep[dep_idx] = true;
                    queue.push_back((dep_idx, next_depth));
                }
            }
        }
        keep
    };

    let kept_count = keep.iter().filter(|&&k| k).count();
    let mut next_nodes = HashMap::with_capacity(kept_count);
    for ((k, v), keep_node) in keys.into_iter().zip(vals).zip(keep) {
        if keep_node {
            next_nodes.insert(k, v);
        }
    }
    graph.nodes = next_nodes;

    // Make the subtree root act as the new root
    if let Some(node) = graph.nodes.get_mut(subtree_root) {
        node.is_root = true;
        node.depth = 0;
    }
    graph.roots = vec![subtree_root.to_string()];
}

/// Restrict the graph to only the subtree rooted at the given key.
#[cfg(test)]
fn restrict_to_subtree(graph: &mut DepGraph, subtree_root: &str) {
    restrict_to_subtree_nodes(graph, subtree_root);
    graph_render::recompute_stats(graph);
}

/// Remove nodes not reachable from the root without recomputing summary stats yet.
fn prune_unreachable_nodes(graph: &mut DepGraph) {
    let old_nodes = std::mem::take(&mut graph.nodes);
    let mut keys = Vec::with_capacity(old_nodes.len());
    let mut vals = Vec::with_capacity(old_nodes.len());
    for (k, v) in old_nodes {
        keys.push(k);
        vals.push(v);
    }
    let keep = {
        let idx_by_key: HashMap<&str, usize> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), i))
            .collect();
        let mut keep = vec![false; keys.len()];
        let mut queue: VecDeque<(usize, usize)> = VecDeque::with_capacity(graph.roots.len());
        for root_key in &graph.roots {
            if let Some(&root_idx) = idx_by_key.get(root_key.as_str())
                && !keep[root_idx]
            {
                keep[root_idx] = true;
                queue.push_back((root_idx, 0));
            }
        }
        while let Some((idx, depth)) = queue.pop_front() {
            vals[idx].depth = depth;
            let next_depth = depth + 1;
            for dep_key in &vals[idx].dependencies {
                if let Some(&dep_idx) = idx_by_key.get(dep_key.as_str())
                    && !keep[dep_idx]
                {
                    keep[dep_idx] = true;
                    queue.push_back((dep_idx, next_depth));
                }
            }
        }
        keep
    };

    let kept_count = keep.iter().filter(|&&k| k).count();
    let mut next_nodes = HashMap::with_capacity(kept_count);
    for ((k, v), keep_node) in keys.into_iter().zip(vals).zip(keep) {
        if keep_node {
            next_nodes.insert(k, v);
        }
    }
    graph.nodes = next_nodes;
}

/// Remove nodes not reachable from the root.
/// This ensures that when --prod or --dev filters direct deps,
/// transitive dependencies of excluded packages are also removed.
#[cfg(test)]
fn prune_unreachable(graph: &mut DepGraph) {
    prune_unreachable_nodes(graph);
    graph_render::recompute_stats(graph);
}

#[cfg(test)]
mod tests {
    use super::*;
    use graph_render::DepGraph;
    use lpm_lockfile::LockedPackage;

    fn test_packages() -> Vec<LockedPackage> {
        vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "express".into(),
                version: "4.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,
                dependencies: vec!["accepts@1.0.0".into()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "accepts".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,
                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "test-lib".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,
                dependencies: vec!["test-util@1.0.0".into()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "test-util".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,
                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]
    }

    /// --prod should prune transitive deps of dev-only packages.
    #[test]
    fn prune_unreachable_removes_dev_transitive_deps() {
        let prod_deps: HashSet<String> = ["express"].iter().map(|s| s.to_string()).collect();
        let mut graph = DepGraph::from_lockfile(&test_packages(), &prod_deps, "my-app@1.0.0");

        // Before pruning, orphaned dev deps exist
        assert!(graph.nodes.contains_key("test-lib@1.0.0"));
        assert!(graph.nodes.contains_key("test-util@1.0.0"));

        prune_unreachable(&mut graph);

        // After pruning, dev deps and their transitive deps are gone
        assert!(!graph.nodes.contains_key("test-lib@1.0.0"));
        assert!(!graph.nodes.contains_key("test-util@1.0.0"));
        // Prod deps remain
        assert!(graph.nodes.contains_key("express@4.0.0"));
        assert!(graph.nodes.contains_key("accepts@1.0.0"));
        assert!(graph.nodes.contains_key("my-app@1.0.0"));
        assert_eq!(graph.stats.total_packages, 2); // excludes synthetic root
    }

    /// --dev should prune production deps and their transitive deps.
    #[test]
    fn prune_unreachable_removes_prod_transitive_deps() {
        let dev_deps: HashSet<String> = ["test-lib"].iter().map(|s| s.to_string()).collect();
        let mut graph = DepGraph::from_lockfile(&test_packages(), &dev_deps, "my-app@1.0.0");

        prune_unreachable(&mut graph);

        // Prod deps should be gone
        assert!(!graph.nodes.contains_key("express@4.0.0"));
        assert!(!graph.nodes.contains_key("accepts@1.0.0"));
        // Dev deps remain
        assert!(graph.nodes.contains_key("test-lib@1.0.0"));
        assert!(graph.nodes.contains_key("test-util@1.0.0"));
        assert_eq!(graph.stats.total_packages, 2);
    }

    /// find_package_key should match by exact key or by name.
    #[test]
    fn find_package_key_by_name_and_exact() {
        let all_deps: HashSet<String> = ["express", "test-lib"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let graph = DepGraph::from_lockfile(&test_packages(), &all_deps, "my-app@1.0.0");

        // Exact key match
        assert_eq!(
            find_package_key(&graph, "express@4.0.0"),
            Ok(Some("express@4.0.0".into()))
        );

        // Name-only match
        assert_eq!(
            find_package_key(&graph, "accepts"),
            Ok(Some("accepts@1.0.0".into()))
        );

        // No match
        assert_eq!(find_package_key(&graph, "lodash"), Ok(None));

        // Should not match root node
        assert_eq!(find_package_key(&graph, "my-app"), Ok(None));
    }

    #[test]
    fn find_package_key_does_not_select_project_root_by_exact_coordinate() {
        let direct_deps: HashSet<String> = ["express"].into_iter().map(str::to_string).collect();
        let graph = DepGraph::from_lockfile(&test_packages(), &direct_deps, "my-app@1.0.0");

        assert_eq!(find_package_key(&graph, "my-app@1.0.0"), Ok(None));
    }

    #[test]
    fn find_package_key_rejects_ambiguous_public_coordinate_for_contextual_instances() {
        let source = "registry+https://registry.npmjs.org";
        let first_id =
            lpm_common::PackageInstanceId::derive("plugin", "1.0.0", source, "root/first/plugin");
        let second_id =
            lpm_common::PackageInstanceId::derive("plugin", "1.0.0", source, "root/second/plugin");
        let packages = vec![
            LockedPackage {
                instance_id: Some(first_id),
                name: "plugin".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            },
            LockedPackage {
                instance_id: Some(second_id),
                name: "plugin".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            },
        ];
        let graph = DepGraph::from_lockfile(
            &packages,
            &HashSet::from(["plugin".to_string()]),
            "app@1.0.0",
        );
        let mut expected_keys = [
            format!("plugin@1.0.0#{first_id}"),
            format!("plugin@1.0.0#{second_id}"),
        ];
        expected_keys.sort_unstable();

        assert_eq!(
            find_package_key(&graph, "plugin@1.0.0"),
            Err(expected_keys.to_vec())
        );
    }

    #[test]
    fn find_package_key_name_ties_use_the_lexicographically_first_key() {
        let packages: Vec<LockedPackage> = (0..16)
            .map(|version| LockedPackage {
                name: "plugin".into(),
                version: format!("{version:02}.0.0"),
                ..Default::default()
            })
            .collect();
        let graph = DepGraph::from_lockfile(
            &packages,
            &HashSet::from(["plugin".to_string()]),
            "app@1.0.0",
        );

        assert_eq!(
            find_package_key(&graph, "plugin"),
            Ok(Some("plugin@00.0.0".to_string()))
        );
    }

    #[test]
    fn graph_without_package_manifest_roots_every_exact_package_instance() {
        let source = "registry+https://registry.npmjs.org";
        let parent_id =
            lpm_common::PackageInstanceId::derive("parent", "1.0.0", source, "root/parent");
        let leaf_id =
            lpm_common::PackageInstanceId::derive("leaf", "1.0.0", source, "root/parent/leaf");
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.packages = vec![
            LockedPackage {
                instance_id: Some(leaf_id),
                name: "leaf".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            },
            LockedPackage {
                instance_id: Some(parent_id),
                name: "parent".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                dependencies: vec!["leaf@1.0.0".into()],
                dependency_targets: std::collections::BTreeMap::from([("leaf".into(), leaf_id)]),
                ..Default::default()
            },
        ];
        lockfile.root_resolutions.insert(
            "parent".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(parent_id),
                package: "parent".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        let all_package_names = HashSet::from(["leaf".to_string(), "parent".to_string()]);

        let graph = build_graph(&lockfile, &all_package_names, "project@0.0.0", false).unwrap();

        assert_eq!(
            graph.nodes["project@0.0.0"].dependencies,
            vec!["leaf@1.0.0".to_string(), "parent@1.0.0".to_string()]
        );
    }

    /// restrict_to_subtree should keep only the package and its transitive deps.
    #[test]
    fn restrict_to_subtree_keeps_only_descendants() {
        let all_deps: HashSet<String> = ["express", "test-lib"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut graph = DepGraph::from_lockfile(&test_packages(), &all_deps, "my-app@1.0.0");

        restrict_to_subtree(&mut graph, "express@4.0.0");

        // express is now root
        assert!(graph.nodes["express@4.0.0"].is_root);
        assert_eq!(graph.nodes["express@4.0.0"].depth, 0);

        // accepts is a child of express
        assert!(graph.nodes.contains_key("accepts@1.0.0"));
        assert_eq!(graph.nodes["accepts@1.0.0"].depth, 1);

        // test-lib and test-util are gone
        assert!(!graph.nodes.contains_key("test-lib@1.0.0"));
        assert!(!graph.nodes.contains_key("test-util@1.0.0"));
        assert!(!graph.nodes.contains_key("my-app@1.0.0"));

        // Stats are correct
        assert_eq!(graph.stats.total_packages, 2);
        assert_eq!(graph.stats.npm_packages, 2);
    }

    // ── Integration tests: real fixture lockfile ─────────────────────

    fn fixture_path() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/graph-project")
    }

    fn load_fixture_graph() -> DepGraph {
        let dir = fixture_path();
        let lockfile = lpm_lockfile::Lockfile::read_from_file(&dir.join("lpm.lock")).unwrap();
        let content = std::fs::read_to_string(dir.join("package.json")).unwrap();
        let pkg: serde_json::Value = serde_json::from_str(&content).unwrap();
        let mut deps = HashSet::new();
        if let Some(d) = pkg.get("dependencies").and_then(|d| d.as_object()) {
            for key in d.keys() {
                deps.insert(key.clone());
            }
        }
        if let Some(d) = pkg.get("devDependencies").and_then(|d| d.as_object()) {
            for key in d.keys() {
                deps.insert(key.clone());
            }
        }
        let name = pkg["name"].as_str().unwrap();
        let version = pkg["version"].as_str().unwrap();
        DepGraph::from_lockfile(&lockfile.packages, &deps, &format!("{name}@{version}"))
    }

    #[test]
    fn fixture_graph_loads_correctly() {
        let graph = load_fixture_graph();
        // 8 real packages: express, accepts, debug, ms@2.0.0, ms@2.1.3,
        // mime-types, neo.highlight, vitest
        assert_eq!(graph.stats.total_packages, 8);
        assert_eq!(graph.stats.lpm_packages, 1);
        assert!(graph.nodes.contains_key("graph-test-project@1.0.0"));
        assert!(graph.nodes["graph-test-project@1.0.0"].is_root);
    }

    #[test]
    fn fixture_graph_has_duplicates() {
        let graph = load_fixture_graph();
        assert_eq!(graph.stats.duplicates.len(), 1);
        assert_eq!(graph.stats.duplicates[0].0, "ms");
    }

    #[test]
    fn fixture_tree_output() {
        let graph = load_fixture_graph();
        let tree = graph_render::render_tree(&graph, false);
        assert!(tree.contains("express@4.22.1"));
        assert!(tree.contains("@lpm.dev/neo.highlight@1.1.1"));
        assert!(tree.contains("vitest@1.6.0"));
        assert!(tree.contains("8 packages"));
    }

    #[test]
    fn fixture_json_output() {
        let graph = load_fixture_graph();
        let json = graph_render::render_json(&graph).expect("render graph JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["packages"].as_u64().unwrap(), 8);
        assert_eq!(parsed["root"].as_str().unwrap(), "graph-test-project@1.0.0");
        assert!(parsed["nodes"].as_array().unwrap().len() > 8); // includes root node
        assert!(!parsed["edges"].as_array().unwrap().is_empty());
    }

    #[test]
    fn fixture_dot_output() {
        let graph = load_fixture_graph();
        let dot = graph_render::render_dot(&graph);
        assert!(dot.starts_with("digraph deps {"));
        assert!(dot.contains("express"));
        assert!(dot.contains("->"));
        assert!(dot.ends_with("}\n"));
    }

    #[test]
    fn fixture_mermaid_output() {
        let graph = load_fixture_graph();
        let mermaid = graph_render::render_mermaid(&graph);
        assert!(mermaid.starts_with("graph LR"));
        assert!(mermaid.contains("-->"));
        // IDs should not contain @ or .
        for line in mermaid.lines() {
            if line.contains("-->") {
                assert!(
                    !line.contains('@'),
                    "Mermaid edge IDs must not contain @: {line}"
                );
            }
        }
    }

    #[test]
    fn fixture_stats_output() {
        let graph = load_fixture_graph();
        let stats = graph_render::render_stats(&graph);
        assert!(stats.contains("8 packages"));
        assert!(stats.contains("1 LPM"));
        assert!(stats.contains("Duplicates: 1"));
    }

    #[test]
    fn fixture_html_output() {
        let graph = load_fixture_graph();
        let html = graph_render::render_html(&graph).expect("render graph HTML");
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("LPM Dependency Graph"));
        // Stats should be HTML-escaped in the header
        assert!(html.contains("8 packages"));
        // JSON data should be embedded
        assert!(html.contains("express"));
    }

    #[test]
    fn fixture_why_transitive() {
        let graph = load_fixture_graph();
        let why = graph_render::render_why(&graph, "ms", None, None);
        assert!(why.contains("required by"));
        assert!(why.contains("→"));
        // ms has two reachable versions
        assert!(why.contains("2 versions installed"));
    }

    #[test]
    fn fixture_why_direct() {
        let graph = load_fixture_graph();
        let why = graph_render::render_why(&graph, "express", None, None);
        assert!(why.contains("direct dependency"));
        assert!(why.contains("required by"));
    }

    #[test]
    fn fixture_why_not_found() {
        let graph = load_fixture_graph();
        let why = graph_render::render_why(&graph, "lodash", None, None);
        assert!(why.contains("not in your dependency tree"));
    }

    #[test]
    fn fixture_depth_limit() {
        let mut graph = load_fixture_graph();
        // --depth 2 keeps root + direct deps (express, neo.highlight, vitest)
        graph_render::prune_to_depth(&mut graph, 2);
        graph_render::recompute_stats(&mut graph);
        let tree = graph_render::render_tree(&graph, false);
        assert!(tree.contains("express@4.22.1"), "direct dep should show");
        // ms is at depth 3+ (root→express→debug→ms), should NOT appear
        assert!(!tree.contains("ms@2.0.0"), "deep dep should be hidden");
    }

    /// Depth-prune is applied at the graph level so non-tree formats see
    /// the same truncated set. Regression for the bug where `--depth N`
    /// only pruned the tree renderer and left dot/json/html unaffected.
    #[test]
    fn fixture_depth_limit_applies_to_json_format() {
        let mut graph = load_fixture_graph();
        graph_render::prune_to_depth(&mut graph, 2);
        graph_render::recompute_stats(&mut graph);
        let json = graph_render::render_json(&graph).expect("render graph JSON");
        assert!(json.contains("express"), "direct dep should be in JSON");
        // ms is depth 3+; before the fix this would still appear in JSON.
        assert!(
            !json.contains("\"ms\""),
            "deep dep should be pruned from JSON: {json}"
        );
        // Stats reflect the pruned graph, not the original.
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            parsed["packages"].as_u64().unwrap() < 8,
            "package count should drop after depth prune: {json}"
        );
    }

    /// Helper: apply graph-level filter (matches what `run()` does).
    fn apply_filter(graph: &mut DepGraph, filter: &str) {
        graph_render::filter_graph(graph, filter);
        graph_render::recompute_stats(graph);
    }

    #[test]
    fn fixture_filter_tree() {
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        let tree = graph_render::render_tree(&graph, false);
        assert!(tree.contains("debug@2.6.9"), "matched node should show");
        assert!(tree.contains("express"), "parent of match should show");
        assert!(
            !tree.contains("neo.highlight"),
            "unrelated subtree should be hidden: {tree}"
        );
        assert!(
            !tree.contains("vitest"),
            "unrelated subtree should be hidden: {tree}"
        );
    }

    #[test]
    fn fixture_filter_json() {
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        let json = graph_render::render_json(&graph).expect("render graph JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let nodes = parsed["nodes"].as_array().unwrap();
        let node_names: Vec<&str> = nodes.iter().map(|n| n["name"].as_str().unwrap()).collect();
        assert!(
            node_names.contains(&"debug"),
            "JSON should contain matched node: {node_names:?}"
        );
        assert!(
            node_names.contains(&"express"),
            "JSON should contain parent of match: {node_names:?}"
        );
        assert!(
            !node_names.contains(&"vitest"),
            "JSON should not contain unrelated nodes: {node_names:?}"
        );
        assert!(
            !node_names.contains(&"@lpm.dev/neo.highlight"),
            "JSON should not contain unrelated nodes: {node_names:?}"
        );
    }

    #[test]
    fn fixture_filter_dot() {
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        let dot = graph_render::render_dot(&graph);
        assert!(dot.contains("debug"), "DOT should contain matched node");
        assert!(
            dot.contains("express"),
            "DOT should contain parent of match"
        );
        assert!(
            !dot.contains("vitest"),
            "DOT should not contain unrelated nodes: {dot}"
        );
        assert!(
            !dot.contains("neo.highlight"),
            "DOT should not contain unrelated nodes: {dot}"
        );
    }

    #[test]
    fn fixture_filter_mermaid() {
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        let mermaid = graph_render::render_mermaid(&graph);
        assert!(
            mermaid.contains("debug"),
            "Mermaid should contain matched node"
        );
        assert!(
            mermaid.contains("express"),
            "Mermaid should contain parent of match"
        );
        assert!(
            !mermaid.contains("vitest"),
            "Mermaid should not contain unrelated nodes: {mermaid}"
        );
    }

    #[test]
    fn fixture_filter_stats() {
        let mut graph = load_fixture_graph();
        let before = graph.stats.total_packages;
        apply_filter(&mut graph, "debug");
        let after = graph.stats.total_packages;
        assert!(
            after < before,
            "filter should reduce package count: before={before}, after={after}"
        );
        let stats = graph_render::render_stats(&graph);
        assert!(
            !stats.contains("8 packages"),
            "stats should reflect filtered count: {stats}"
        );
    }

    #[test]
    fn fixture_filter_html() {
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        let html = graph_render::render_html(&graph).expect("render graph HTML");
        assert!(html.contains("debug"), "HTML should contain matched node");
        assert!(
            !html.contains("vitest"),
            "HTML should not contain unrelated nodes"
        );
    }

    #[test]
    fn filter_keeps_matched_nodes_subtree() {
        // When filtering for "debug", its dep "ms" should also be included
        let mut graph = load_fixture_graph();
        apply_filter(&mut graph, "debug");
        assert!(
            graph.nodes.contains_key("ms@2.0.0"),
            "filter should keep deps of matched node (debug→ms)"
        );
    }

    #[test]
    fn fixture_prod_only() {
        // Verify fixture loads without error (also exercises the graph builder)
        let _full_graph = load_fixture_graph();

        // Build with prod-only
        let dir = fixture_path();
        let lockfile = lpm_lockfile::Lockfile::read_from_file(&dir.join("lpm.lock")).unwrap();
        let prod_deps: HashSet<String> = ["express", "@lpm.dev/neo.highlight"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut prod_graph =
            DepGraph::from_lockfile(&lockfile.packages, &prod_deps, "graph-test-project@1.0.0");
        prune_unreachable(&mut prod_graph);

        // vitest and ms@2.1.3 should be gone (dev deps)
        assert!(!prod_graph.nodes.contains_key("vitest@1.6.0"));
        assert!(!prod_graph.nodes.contains_key("ms@2.1.3"));
        // express and its transitive deps should remain
        assert!(prod_graph.nodes.contains_key("express@4.22.1"));
        assert!(prod_graph.nodes.contains_key("debug@2.6.9"));
    }

    #[test]
    fn fixture_package_subtree() {
        let _full_graph = load_fixture_graph();
        let dir = fixture_path();
        let lockfile = lpm_lockfile::Lockfile::read_from_file(&dir.join("lpm.lock")).unwrap();
        let all_deps: HashSet<String> = ["express", "@lpm.dev/neo.highlight", "vitest"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut sub_graph =
            DepGraph::from_lockfile(&lockfile.packages, &all_deps, "graph-test-project@1.0.0");
        restrict_to_subtree(&mut sub_graph, "express@4.22.1");

        // express is now root
        assert!(sub_graph.nodes["express@4.22.1"].is_root);
        // vitest and neo.highlight are gone
        assert!(!sub_graph.nodes.contains_key("vitest@1.6.0"));
        assert!(!sub_graph.nodes.contains_key("@lpm.dev/neo.highlight@1.1.1"));
        // express's transitive deps remain
        assert!(sub_graph.nodes.contains_key("debug@2.6.9"));
        assert!(sub_graph.nodes.contains_key("ms@2.0.0"));
    }

    #[test]
    fn fixture_no_lockfile_errors() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        // Create a package.json but no lockfile
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"test","version":"1.0.0"}"#,
        )
        .unwrap();

        let client = lpm_registry::RegistryClient::new();
        let result = rt.block_on(run(
            &client,
            dir.path(),
            None,
            None,
            None,
            GraphFormat::Tree,
            None,
            None,
            None,
            false,
            false,
            false,
            false, // no_open
        ));
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("no lpm.lock found"),
            "should error about missing lockfile: {err}"
        );
    }

    #[test]
    fn buffered_html_output_is_byte_identical_to_direct_render() {
        let graph = load_fixture_graph();
        let direct = graph_render::render_html(&graph).expect("direct render");
        let mut buffered = Vec::new();
        write_html_buffered(&mut buffered, &graph).expect("buffered render");
        assert_eq!(buffered, direct.as_bytes());
    }

    #[test]
    fn failing_html_flush_leaves_existing_graph_html_untouched() {
        struct FailOnFlushWriter<W> {
            inner: W,
        }

        impl<W: Write> Write for FailOnFlushWriter<W> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.inner.write(buf)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("simulated flush failure"))
            }
        }

        let graph = load_fixture_graph();
        let dir = tempfile::tempdir().unwrap();
        let out_dir = open_graph_output_directory(dir.path()).unwrap();
        let existing_path = dir.path().join(".lpm").join("graph.html");
        std::fs::write(&existing_path, b"previous-graph-html").unwrap();

        let err =
            lpm_common::write_file_atomic_in_dir_with(&out_dir, OsStr::new("graph.html"), |file| {
                write_html_buffered(FailOnFlushWriter { inner: file }, &graph)
            })
            .expect_err("flush failure must abort atomic replacement");
        assert!(
            err.to_string().contains("simulated flush failure"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&existing_path).unwrap(),
            b"previous-graph-html",
            "existing graph.html must remain intact when flush fails"
        );
    }

    #[test]
    fn resolve_workspace_member_target_handles_aliases_and_semver_bounds() {
        let member = lpm_workspace::WorkspaceMember {
            path: std::path::PathBuf::from("/ws/packages/lib"),
            package: lpm_workspace::PackageJson {
                name: Some("@ws/lib".into()),
                version: Some("1.2.0".into()),
                ..Default::default()
            },
        };
        let members_by_name =
            HashMap::from([("@ws/lib".to_string(), ("packages/lib".to_string(), &member))]);

        assert_eq!(
            resolve_workspace_member_target("lib-alias", "workspace:@ws/lib@*", &members_by_name)
                .map(|(imp, _)| imp),
            Some("packages/lib")
        );
        assert_eq!(
            resolve_workspace_member_target("@ws/lib", "^1.0.0", &members_by_name)
                .map(|(imp, _)| imp),
            Some("packages/lib")
        );
        assert!(
            resolve_workspace_member_target("@ws/lib", "^2.0.0", &members_by_name).is_none(),
            "non-matching semver range must not create a false workspace edge"
        );
    }
}
