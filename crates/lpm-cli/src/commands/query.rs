//! `lpm query` — CSS-like dependency tree inspection.
//!
//! Queries installed packages using a selector syntax that targets
//! behavioral tags, state, and dependency relationships.
//!
//! ## Examples
//!
//! ```bash
//! lpm query ":eval"                   # All packages using eval
//! lpm query ":scripts:not(:built)"    # Unbuilt packages with scripts
//! lpm query ":root > :network"        # Direct deps that access network
//! lpm query ":eval:child-process"     # Packages with eval AND child_process
//! lpm query ":eval,:network"          # Packages with eval OR network
//! lpm query "#express"                # Package by exact name
//! lpm query --count                   # Tag counts grouped by severity
//! lpm query ":eval" --assert-none     # CI gate: exit 1 if any match
//! ```

use crate::commands::audit::inventory::PackageInventory;
use crate::install_ui;
use futures::{StreamExt, TryStreamExt};
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_registry::RegistryClient;
use lpm_security::behavioral::PackageAnalysis;
use lpm_security::query::{
    self, DepGraph, DepGraphEntry, EvalCache, ExpectConstraint, PackageContext, PseudoClass,
    QueryCapabilities, Selector, Severity, Truth, UnsupportedSelector, count_all_tags,
    evaluate_with_cache, evaluate_with_key, parse_selector,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

/// Lifecycle script phases to check for `has_scripts`.
const LIFECYCLE_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];

/// Build state marker filename (must match build.rs).
const BUILD_MARKER: &str = ".lpm-built";

const QUERY_CLI_CAPABILITIES: QueryCapabilities = QueryCapabilities::IDENTITY
    .union(QueryCapabilities::BEHAVIORAL)
    .union(QueryCapabilities::SCRIPTS)
    .union(QueryCapabilities::BUILT)
    .union(QueryCapabilities::VULNERABILITIES)
    .union(QueryCapabilities::DEPRECATIONS)
    .union(QueryCapabilities::SKILLS)
    .union(QueryCapabilities::DEPENDENCY_GRAPH)
    .union(QueryCapabilities::ROOT)
    .union(QueryCapabilities::WORKSPACE_ROOT);

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum QueryFormat {
    List,
    Count,
    Mermaid,
}

impl fmt::Display for QueryFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::List => "list",
            Self::Count => "count",
            Self::Mermaid => "mermaid",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct QueryDataRequirements {
    analysis: bool,
    scripts: bool,
    built: bool,
    vulnerabilities: bool,
    deprecations: bool,
    skills: bool,
}

impl QueryDataRequirements {
    /// Data strictly required to evaluate the selector (or `--count`).
    fn for_filter(selector: Option<&Selector>, count_mode: bool) -> Self {
        if count_mode {
            return Self {
                analysis: true,
                scripts: true,
                built: false,
                vulnerabilities: true,
                deprecations: false,
                skills: false,
            };
        }
        let Some(selector) = selector else {
            return Self::default();
        };
        let caps = selector.capabilities();
        Self {
            analysis: caps.contains(QueryCapabilities::BEHAVIORAL),
            scripts: caps.contains(QueryCapabilities::SCRIPTS),
            built: caps.contains(QueryCapabilities::BUILT),
            vulnerabilities: caps.contains(QueryCapabilities::VULNERABILITIES),
            deprecations: caps.contains(QueryCapabilities::DEPRECATIONS),
            skills: caps.contains(QueryCapabilities::SKILLS),
        }
    }

    /// Extra data rendered for matched rows in list output. Loaded lazily only
    /// for packages that matched the selector.
    fn for_display(
        count_mode: bool,
        json_output: bool,
        verbose: bool,
        format: QueryFormat,
    ) -> Self {
        let human_list = !count_mode && !json_output && format == QueryFormat::List;
        let verbose_json = !count_mode && json_output && verbose && format == QueryFormat::List;
        Self {
            analysis: human_list || verbose_json,
            scripts: human_list || verbose_json,
            built: human_list || verbose_json,
            vulnerabilities: verbose_json,
            deprecations: false,
            skills: false,
        }
    }

    /// Fields present in `self` that are not already satisfied by `already`.
    fn without(self, already: Self) -> Self {
        Self {
            analysis: self.analysis && !already.analysis,
            scripts: self.scripts && !already.scripts,
            built: self.built && !already.built,
            vulnerabilities: self.vulnerabilities && !already.vulnerabilities,
            deprecations: self.deprecations && !already.deprecations,
            skills: self.skills && !already.skills,
        }
    }

    fn needs_disk_state(self) -> bool {
        self.scripts || self.built || self.skills
    }
}

/// A `lpm query` selector as typed, with its parsed form.
#[derive(Debug, Clone)]
pub(crate) struct QuerySelector {
    raw: String,
    parsed: Selector,
}

impl QuerySelector {
    fn into_parts(self) -> (String, Selector) {
        (self.raw, self.parsed)
    }
}

/// clap `value_parser` for the `lpm query` selector: a selector `lpm query`
/// can evaluate.
pub(crate) fn parse_query_selector(raw: &str) -> Result<QuerySelector, String> {
    let parsed = parse_selector(raw).map_err(|e| format!("Invalid selector: {e}"))?;
    if let Some(unsupported) = parsed.first_unsupported_capability(QUERY_CLI_CAPABILITIES) {
        if unsupported == UnsupportedSelector::PseudoClass(PseudoClass::Malware) {
            return Err(
                "`:malware` needs a security verdict, which `lpm query` doesn't fetch; skills policies (`package.json > lpm > skills`) get verdicts once `skills.security-provider` is socket".into(),
            );
        }
        return Err(format!(
            "`{}` is not supported by `lpm query`",
            unsupported.display_name()
        ));
    }
    Ok(QuerySelector {
        raw: raw.to_owned(),
        parsed,
    })
}

/// clap `value_parser` for `--expect` / `--expect-results`.
pub(crate) fn parse_expect_constraint(raw: &str) -> Result<ExpectConstraint, String> {
    ExpectConstraint::parse(raw)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    selector: Option<QuerySelector>,
    count_mode: bool,
    json_output: bool,
    verbose: bool,
    expectation: Option<ExpectConstraint>,
    format: QueryFormat,
) -> Result<(), LpmError> {
    debug_assert_ne!(
        count_mode,
        selector.is_some(),
        "clap requires a selector unless --count, and rejects both"
    );
    let store_version = lpm_store::StoreVersion::from_env();
    let (selector_raw, selector) = selector.map(QuerySelector::into_parts).unzip();
    let selector_str = selector_raw.as_deref();
    let filter_requirements = QueryDataRequirements::for_filter(selector.as_ref(), count_mode);
    let display_requirements =
        QueryDataRequirements::for_display(count_mode, json_output, verbose, format);
    let mut pre_discovery = PackageInventory::discover(project_dir)?;
    if selector
        .as_ref()
        .is_some_and(|selector| selector.uses_workspace_root())
    {
        pre_discovery.include_workspace_root_graph();
    }
    let is_lpm_project =
        pre_discovery.manager == crate::commands::audit::discovery::ManagerKind::Lpm;

    if format == QueryFormat::Mermaid && !is_lpm_project {
        return Err(LpmError::Query(
            "Mermaid output is only supported for LPM-managed projects.".into(),
        ));
    }

    let lpm_root = if is_lpm_project {
        Some(lpm_common::LpmRoot::from_env()?)
    } else {
        None
    };

    let extra_display = display_requirements.without(filter_requirements);
    let needs_network_filter =
        filter_requirements.vulnerabilities || filter_requirements.deprecations;
    let needs_dependency_graph = selector
        .as_ref()
        .is_some_and(Selector::needs_dependency_graph);
    let uses_root_anchor = selector.as_ref().is_some_and(|selector| {
        let caps = selector.capabilities();
        caps.contains(QueryCapabilities::ROOT) || caps.contains(QueryCapabilities::WORKSPACE_ROOT)
    });

    // When no network call is needed during filtering, keep initial loading,
    // evaluation, and matched-row display enrichment under a single shared store
    // lock so we neither re-acquire the lock nor open a TOCTOU window.
    let run_single_lock_local = !count_mode && !needs_network_filter;

    let mut disk_state = PackageDiskState::default();
    let mut external_state = ExternalPackageState::default();
    let mut precomputed_eval: Option<(Vec<usize>, usize)> = None;

    let mut inv: PackageInventory = if run_single_lock_local {
        let selector_ref = selector
            .as_ref()
            .expect("clap requires a selector unless --count");
        let load_and_eval =
            |root: Option<&lpm_common::LpmRoot>| -> Result<PackageInventory, LpmError> {
                let mut inv = PackageInventory::from_discovery_with_options(
                    pre_discovery,
                    store_version,
                    root,
                    filter_requirements.analysis,
                );
                inv.retain_installed();
                if inv.discovery.packages.is_empty() {
                    return Ok(inv);
                }
                if filter_requirements.needs_disk_state() {
                    disk_state = load_package_disk_state(
                        &inv,
                        root,
                        inv.baseline_index.as_ref(),
                        filter_requirements,
                    )?;
                }
                if filter_requirements.analysis {
                    require_complete_analysis(&inv)?;
                }
                let root_dep_names =
                    if needs_dependency_graph && uses_root_anchor && !is_lpm_project {
                        read_root_dependencies(&inv.discovery.project_root)?
                    } else {
                        HashSet::new()
                    };
                let workspace_root_dep_names = if needs_dependency_graph
                    && selector_ref.uses_workspace_root()
                    && let Some(workspace) = inv.discovery.workspace_root.as_ref()
                {
                    read_root_dependencies(&workspace.project_root)?
                } else {
                    HashSet::new()
                };
                let (matched, undecided) = evaluate_selector_matches(
                    &inv,
                    is_lpm_project,
                    selector_ref,
                    needs_dependency_graph,
                    filter_requirements,
                    &disk_state,
                    &external_state,
                    &root_dep_names,
                    &workspace_root_dep_names,
                );
                if format == QueryFormat::List && !matched.is_empty() {
                    if extra_display.analysis || extra_display.needs_disk_state() {
                        enrich_local_display(
                            &mut inv,
                            &mut disk_state,
                            &matched,
                            root,
                            extra_display,
                        );
                    } else if !filter_requirements.analysis {
                        inv.resolve_source_paths_for(&matched, root);
                    }
                }
                precomputed_eval = Some((matched, undecided));
                Ok(inv)
            };

        if let Some(ref root) = lpm_root {
            lpm_common::with_shared_lock(root.store_lock(), || load_and_eval(Some(root)))?
        } else {
            load_and_eval(None)?
        }
    } else if let Some(ref root) = lpm_root {
        let lock_path = root.store_lock();
        lpm_common::with_shared_lock(lock_path, || {
            let mut inv = PackageInventory::from_discovery_with_options(
                pre_discovery,
                store_version,
                Some(root),
                filter_requirements.analysis,
            );
            inv.retain_installed();
            if filter_requirements.needs_disk_state() {
                disk_state = load_package_disk_state(
                    &inv,
                    Some(root),
                    inv.baseline_index.as_ref(),
                    filter_requirements,
                )?;
            }
            Ok(inv)
        })?
    } else {
        let mut inv = PackageInventory::from_discovery_with_options(
            pre_discovery,
            store_version,
            None,
            filter_requirements.analysis,
        );
        inv.retain_installed();
        if filter_requirements.needs_disk_state() {
            disk_state = load_package_disk_state(&inv, None, None, filter_requirements)?;
        }
        inv
    };

    if inv.discovery.packages.is_empty() {
        if count_mode {
            run_count_mode(&[], json_output);
            return Ok(());
        }
        let selector_str = selector_str.expect("clap requires a selector unless --count");
        let expectation_passed = expectation.is_none_or(|c| c.is_satisfied(0, 0));
        match format {
            QueryFormat::Mermaid => {
                output_mermaid(&[], &[], selector_str);
                return query_assertion_result(expectation, 0, 0, selector_str, false);
            }
            QueryFormat::Count => {
                if json_output {
                    emit_count_format_json(expectation_passed, selector_str, 0, 0, expectation);
                } else {
                    println!("0");
                }
                return query_assertion_result(expectation, 0, 0, selector_str, json_output);
            }
            QueryFormat::List => {
                if json_output {
                    emit_list_json(expectation_passed, selector_str, 0, Vec::new(), expectation);
                } else {
                    install_ui::warn("No packages found");
                }
                return query_assertion_result(expectation, 0, 0, selector_str, json_output);
            }
        }
    }

    let project_root = inv.discovery.project_root.clone();

    if !run_single_lock_local {
        if filter_requirements.analysis {
            require_complete_analysis(&inv)?;
        }
        if needs_network_filter {
            external_state = load_external_package_state(
                client,
                &project_root,
                &inv.discovery.packages,
                None,
                filter_requirements,
                json_output,
            )
            .await?;
        }
    }

    if count_mode {
        let contexts = inv
            .discovery
            .packages
            .iter()
            .enumerate()
            .map(|(index, package)| PackageContext {
                name: &package.name,
                version: &package.version,
                path: &package.path,
                analysis: inv.analyses[index].as_deref(),
                has_scripts: disk_state.has_scripts(index),
                is_built: disk_state.is_built(index),
                is_vulnerable: Some(external_state.is_vulnerable(
                    index,
                    &package.name,
                    &package.version,
                )),
                is_deprecated: None,
                is_root: false,
                is_workspace_root_dep: false,
                skills: None,
                skill: None,
                malware: None,
            })
            .collect::<Vec<_>>();
        run_count_mode(&contexts, json_output);
        return Ok(());
    }

    let selector_str = selector_str.expect("clap requires a selector unless --count");
    let selector = selector
        .as_ref()
        .expect("clap requires a selector unless --count");

    let (matched_indices, undecided_count) = if let Some(precomputed) = precomputed_eval {
        precomputed
    } else {
        let root_dep_names = if needs_dependency_graph && uses_root_anchor && !is_lpm_project {
            read_root_dependencies(&project_root)?
        } else {
            HashSet::new()
        };
        let workspace_root_dep_names = if needs_dependency_graph
            && selector.uses_workspace_root()
            && let Some(workspace) = inv.discovery.workspace_root.as_ref()
        {
            read_root_dependencies(&workspace.project_root)?
        } else {
            HashSet::new()
        };
        evaluate_selector_matches(
            &inv,
            is_lpm_project,
            selector,
            needs_dependency_graph,
            filter_requirements,
            &disk_state,
            &external_state,
            &root_dep_names,
            &workspace_root_dep_names,
        )
    };

    let expectation_passed =
        expectation.is_none_or(|c| c.is_satisfied(matched_indices.len(), undecided_count));

    if format == QueryFormat::Mermaid {
        let lockfile = is_lpm_project
            .then(|| inv.discovery.retained_lpm_lockfile())
            .flatten();
        if let Some(lf) = lockfile {
            output_mermaid(&matched_indices, &lf.packages, selector_str);
            return query_assertion_result(
                expectation,
                matched_indices.len(),
                undecided_count,
                selector_str,
                false,
            );
        }
        return Err(LpmError::Query(
            "Mermaid output is only supported for LPM-managed projects.".into(),
        ));
    }

    if format == QueryFormat::Count {
        if json_output {
            emit_count_format_json(
                expectation_passed,
                selector_str,
                matched_indices.len(),
                undecided_count,
                expectation,
            );
        } else {
            println!("{}", matched_indices.len());
            if undecided_count > 0 {
                install_ui::warn_untrusted(&format!(
                    "{undecided_count} {} could not be decided for {selector_str}",
                    if undecided_count == 1 {
                        "package"
                    } else {
                        "packages"
                    }
                ));
            }
        }
        return query_assertion_result(
            expectation,
            matched_indices.len(),
            undecided_count,
            selector_str,
            json_output,
        );
    }

    // Lazily enrich matched rows for list display when we could not fold it
    // into the single-lock local path above.
    if !run_single_lock_local && !matched_indices.is_empty() {
        let needs_enrich = extra_display.analysis || extra_display.needs_disk_state();
        let needs_paths = !needs_enrich && !filter_requirements.analysis;
        if needs_enrich || needs_paths {
            if let Some(ref root) = lpm_root {
                lpm_common::with_shared_lock(root.store_lock(), || {
                    if needs_enrich {
                        enrich_local_display(
                            &mut inv,
                            &mut disk_state,
                            &matched_indices,
                            Some(root),
                            extra_display,
                        );
                    } else {
                        inv.resolve_source_paths_for(&matched_indices, Some(root));
                    }
                    Ok(())
                })?;
            } else if needs_enrich {
                enrich_local_display(
                    &mut inv,
                    &mut disk_state,
                    &matched_indices,
                    None,
                    extra_display,
                );
            } else {
                inv.resolve_source_paths_for(&matched_indices, None);
            }
        }
    }
    if !matched_indices.is_empty() && extra_display.vulnerabilities {
        let matched_external = load_external_package_state(
            client,
            &project_root,
            &inv.discovery.packages,
            Some(&matched_indices),
            QueryDataRequirements {
                vulnerabilities: true,
                ..Default::default()
            },
            json_output,
        )
        .await?;
        for (name, versions) in matched_external.vulnerable_versions {
            external_state
                .vulnerable_versions
                .entry(name)
                .or_default()
                .extend(versions);
        }
        if !matched_external.vulnerable_through_dependencies.is_empty() {
            if external_state.vulnerable_through_dependencies.len() < inv.discovery.packages.len() {
                external_state
                    .vulnerable_through_dependencies
                    .resize(inv.discovery.packages.len(), false);
            }
            for &orig_index in &matched_indices {
                if matched_external
                    .vulnerable_through_dependencies
                    .get(orig_index)
                    .copied()
                    .unwrap_or(false)
                {
                    external_state.vulnerable_through_dependencies[orig_index] = true;
                }
            }
        }
    }

    if json_output {
        let json_results: Vec<serde_json::Value> = matched_indices
            .iter()
            .map(|&index| {
                let pkg = &inv.discovery.packages[index];
                let path = inv.source_paths[index]
                    .as_deref()
                    .map_or_else(|| Cow::Borrowed(pkg.path.as_str()), Path::to_string_lossy);
                let mut obj = serde_json::json!({
                    "name": pkg.name,
                    "version": pkg.version,
                });
                if let Some(instance_id) = pkg.instance_id {
                    obj["instance_id"] = serde_json::json!(instance_id.to_string());
                }
                if !path.is_empty() {
                    obj["path"] = serde_json::json!(path.as_ref());
                }
                if filter_requirements.skills {
                    obj["skills"] = serde_json::json!(disk_state.skills(index));
                }
                if verbose {
                    if let Some(analysis) = inv.analyses[index].as_deref() {
                        obj["analysis"] = analysis_to_json(analysis);
                    }
                    if let Some(has_scripts) = disk_state.has_scripts(index) {
                        obj["has_scripts"] = serde_json::json!(has_scripts);
                    }
                    if let Some(is_built) = disk_state.is_built(index) {
                        obj["is_built"] = serde_json::json!(is_built);
                    }
                    obj["is_vulnerable"] = serde_json::json!(external_state.is_vulnerable(
                        index,
                        &pkg.name,
                        &pkg.version
                    ));
                }
                obj
            })
            .collect();

        emit_list_json(
            expectation_passed,
            selector_str,
            undecided_count,
            json_results,
            expectation,
        );
    } else if matched_indices.is_empty() {
        install_ui::warn_untrusted(&format!("No packages match {selector_str}"));
        if undecided_count > 0 {
            install_ui::warn_untrusted(&format!(
                "{undecided_count} {} could not be decided for {selector_str}",
                if undecided_count == 1 {
                    "package"
                } else {
                    "packages"
                }
            ));
        }
    } else {
        for &index in &matched_indices {
            let pkg = &inv.discovery.packages[index];
            let path = inv.source_paths[index]
                .as_deref()
                .map_or_else(|| Cow::Borrowed(pkg.path.as_str()), Path::to_string_lossy);
            let mut state_labels = Vec::new();

            if disk_state.has_scripts(index) == Some(true) {
                state_labels.push("scripts".to_string());
            }
            if disk_state.is_built(index) == Some(true) {
                state_labels.push("built".to_string());
            }

            let state_str = if state_labels.is_empty() {
                install_ui::field("")
            } else {
                install_ui::dim(&format!(" ({})", state_labels.join(", ")))
            };

            let path_suffix =
                if !path.is_empty() && path.as_ref() != format!("node_modules/{}", pkg.name) {
                    install_ui::dim(&format!(" {}", path.as_ref()))
                } else {
                    install_ui::field("")
                };
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "    {}@{}{}{}",
                    &pkg.name,
                    &pkg.version,
                    state_str,
                    path_suffix
                )
            );

            if let Some(skills) = disk_state.skills(index).filter(|skills| !skills.is_empty()) {
                println!(
                    "      {} {}",
                    install_ui::dim("skills:"),
                    install_ui::dim(&skills.join(", "))
                );
            }
            let tags = inv.analyses[index]
                .as_deref()
                .map(collect_active_tags)
                .unwrap_or_default();
            if !tags.is_empty() {
                println!(
                    "      {} {}",
                    install_ui::dim("tags:"),
                    install_ui::dim(&tags.join(", "))
                );
            }
        }
        println!();
        let summary = if undecided_count > 0 {
            format!(
                "{} {} matched {selector_str} ({undecided_count} undecided)",
                matched_indices.len(),
                if matched_indices.len() == 1 {
                    "package"
                } else {
                    "packages"
                }
            )
        } else {
            format!(
                "{} {} matched {selector_str}",
                matched_indices.len(),
                if matched_indices.len() == 1 {
                    "package"
                } else {
                    "packages"
                }
            )
        };
        install_ui::warn_untrusted(&summary);
    }

    query_assertion_result(
        expectation,
        matched_indices.len(),
        undecided_count,
        selector_str,
        json_output,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_selector_matches(
    inv: &PackageInventory,
    is_lpm_project: bool,
    selector: &Selector,
    needs_dependency_graph: bool,
    filter_requirements: QueryDataRequirements,
    disk_state: &PackageDiskState,
    external_state: &ExternalPackageState,
    root_dep_names: &HashSet<String>,
    workspace_root_dep_names: &HashSet<String>,
) -> (Vec<usize>, usize) {
    let make_context = |index: usize| {
        let pkg = &inv.discovery.packages[index];
        PackageContext {
            name: &pkg.name,
            version: &pkg.version,
            path: "",
            analysis: inv.analyses[index].as_deref(),
            has_scripts: disk_state.has_scripts(index),
            is_built: disk_state.is_built(index),
            is_vulnerable: filter_requirements
                .vulnerabilities
                .then(|| external_state.is_vulnerable(index, &pkg.name, &pkg.version)),
            is_deprecated: filter_requirements.deprecations.then(|| {
                external_state
                    .deprecated_versions
                    .get(&pkg.name)
                    .is_some_and(|versions| versions.contains(&pkg.version))
            }),
            is_root: false,
            is_workspace_root_dep: false,
            skills: disk_state.skills(index),
            skill: None,
            malware: None,
        }
    };

    if !needs_dependency_graph {
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();
        let mut matched_indices = Vec::new();
        let mut undecided = 0usize;
        for index in 0..inv.discovery.packages.len() {
            let pkg = make_context(index);
            match evaluate_with_key(selector, &pkg, "", &empty_graph, &empty_all) {
                Truth::True => matched_indices.push(index),
                Truth::Unknown => undecided += 1,
                Truth::False => {}
            }
        }
        return (matched_indices, undecided);
    }

    let owned_graph_keys: Vec<String> = if is_lpm_project {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.analysis_key())
            .collect()
    } else {
        Vec::new()
    };
    let graph_keys: Vec<&str> = if is_lpm_project {
        owned_graph_keys.iter().map(String::as_str).collect()
    } else {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.path.as_str())
            .collect()
    };

    let lockfile = is_lpm_project
        .then(|| inv.discovery.retained_lpm_lockfile())
        .flatten();
    let dep_graph_entries: Vec<DepGraphEntry<'_>>;
    let mut dep_graph = if let Some(lf) = lockfile {
        DepGraph::from_lpm_instances(&lf.packages, &graph_keys, &lf.root_resolutions)
    } else {
        dep_graph_entries = inv
            .discovery
            .packages
            .iter()
            .map(|pkg| DepGraphEntry {
                name: &pkg.name,
                version: &pkg.version,
                path: &pkg.path,
                dependencies: &pkg.dependencies,
            })
            .collect();
        DepGraph::from_instances(&dep_graph_entries, root_dep_names)
    };

    let is_workspace = inv.discovery.workspace_root.is_some();
    let workspace_root_instances: HashSet<_> = inv
        .discovery
        .workspace_root
        .as_ref()
        .into_iter()
        .flat_map(|workspace| workspace.lockfile.root_resolutions.values())
        .filter_map(|resolution| resolution.instance_id)
        .collect();

    if is_workspace
        && (!workspace_root_dep_names.is_empty() || !workspace_root_instances.is_empty())
    {
        let ws_deps: HashSet<&str> = match dep_graph.key_mode {
            query::GraphKeyMode::Name => workspace_root_dep_names
                .iter()
                .map(|s| s.as_str())
                .collect(),
            query::GraphKeyMode::Path => inv
                .discovery
                .packages
                .iter()
                .filter(|p| {
                    workspace_root_dep_names.contains(&p.name)
                        && p.path == format!("node_modules/{}", p.name)
                })
                .map(|p| p.path.as_str())
                .collect(),
            query::GraphKeyMode::Instance => inv
                .discovery
                .packages
                .iter()
                .zip(graph_keys.iter().copied())
                .filter(|(package, _)| {
                    package.instance_id.map_or_else(
                        || workspace_root_dep_names.contains(&package.name),
                        |instance_id| workspace_root_instances.contains(&instance_id),
                    )
                })
                .map(|(_, key)| key)
                .collect(),
        };
        dep_graph.set_workspace_root_deps(ws_deps);
    } else if !is_workspace {
        dep_graph.set_workspace_root_deps(dep_graph.root_deps.clone());
    }

    let all_packages: HashMap<&str, PackageContext<'_>> = graph_keys
        .iter()
        .copied()
        .enumerate()
        .map(|(index, key)| (key, make_context(index)))
        .collect();

    let mut cache = EvalCache::new();
    let mut matched_indices = Vec::new();
    let mut undecided = 0usize;
    for (index, &graph_key) in graph_keys.iter().enumerate() {
        let pkg = make_context(index);
        match evaluate_with_cache(
            selector,
            &pkg,
            graph_key,
            &dep_graph,
            &all_packages,
            &mut cache,
        ) {
            Truth::True => matched_indices.push(index),
            Truth::Unknown => undecided += 1,
            Truth::False => {}
        }
    }
    (matched_indices, undecided)
}

fn enrich_local_display(
    inv: &mut PackageInventory,
    disk_state: &mut PackageDiskState,
    matched_indices: &[usize],
    lpm_root: Option<&lpm_common::LpmRoot>,
    extra_display: QueryDataRequirements,
) {
    if extra_display.analysis {
        inv.load_analyses_for(matched_indices, lpm_root);
    }
    if extra_display.needs_disk_state() {
        enrich_disk_state_for_display(
            disk_state,
            inv,
            matched_indices,
            lpm_root,
            inv.baseline_index.as_ref(),
            extra_display,
        );
    }
}

fn analysis_to_json(analysis: &PackageAnalysis) -> serde_json::Value {
    let mut supply_chain = serde_json::json!({
        "obfuscated": analysis.supply_chain.obfuscated,
        "possible_obfuscation": analysis.supply_chain.possible_obfuscation,
        "high_entropy_strings": analysis.supply_chain.high_entropy_strings,
        "minified": analysis.supply_chain.minified,
        "telemetry": analysis.supply_chain.telemetry,
        "url_strings": analysis.supply_chain.url_strings,
        "trivial": analysis.supply_chain.trivial,
        "protestware": analysis.supply_chain.protestware,
    });
    if analysis.supply_chain.credential_exfiltration {
        supply_chain["credential_exfiltration"] = serde_json::json!(true);
    }
    if analysis.supply_chain.encrypted_execution {
        supply_chain["encrypted_execution"] = serde_json::json!(true);
    }
    if analysis.supply_chain.downloaded_execution {
        supply_chain["downloaded_execution"] = serde_json::json!(true);
    }
    if analysis.supply_chain.destructive_filesystem {
        supply_chain["destructive_filesystem"] = serde_json::json!(true);
    }
    if analysis.supply_chain.obfuscation_confidence != 0.0 {
        supply_chain["obfuscation_confidence"] =
            serde_json::json!(analysis.supply_chain.obfuscation_confidence);
    }

    let mut meta = serde_json::json!({
        "files_scanned": analysis.meta.files_scanned,
        "unparsed_files": analysis.meta.unparsed_files,
        "input_incomplete": analysis.meta.input_incomplete,
        "bytes_scanned": analysis.meta.bytes_scanned,
    });
    if !analysis.meta.evidence.is_empty() {
        let evidence: Vec<serde_json::Value> = analysis
            .meta
            .evidence
            .iter()
            .map(|item| {
                let mut entry = serde_json::json!({
                    "rule_id": item.rule_id,
                    "path": item.path,
                    "reason": item.reason,
                    "file_context": item.file_context,
                });
                if let Some(line) = item.line {
                    entry["line"] = serde_json::json!(line);
                }
                if let Some(column) = item.column {
                    entry["column"] = serde_json::json!(column);
                }
                if let Some(excerpt) = item.excerpt.as_deref() {
                    entry["excerpt"] = serde_json::json!(excerpt);
                }
                if item.sampled {
                    entry["sampled"] = serde_json::json!(true);
                }
                if let Some(score) = item.heuristic_score {
                    entry["heuristic_score"] = serde_json::json!(score);
                }
                entry
            })
            .collect();
        meta["evidence"] = serde_json::Value::Array(evidence);
    }
    if analysis.meta.limit_reached {
        meta["limit_reached"] = serde_json::json!(true);
    }
    if !analysis.meta.url_domains.is_empty() {
        meta["url_domains"] = serde_json::json!(analysis.meta.url_domains);
    }
    if !analysis.meta.oversized_source_files.is_empty() {
        let oversized: Vec<serde_json::Value> = analysis
            .meta
            .oversized_source_files
            .iter()
            .map(|file| {
                let mut entry = serde_json::json!({
                    "path": file.path,
                    "size_bytes": file.size_bytes,
                    "sample_bytes_scanned": file.sample_bytes_scanned,
                });
                if !file.signals.is_empty() {
                    entry["signals"] = serde_json::json!(file.signals);
                }
                if !file.url_domains.is_empty() {
                    entry["url_domains"] = serde_json::json!(file.url_domains);
                }
                if file.minified_filename {
                    entry["minified_filename"] = serde_json::json!(true);
                }
                entry
            })
            .collect();
        meta["oversized_source_files"] = serde_json::Value::Array(oversized);
    }
    if analysis.meta.sampled_files > 0 {
        meta["sampled_files"] = serde_json::json!(analysis.meta.sampled_files);
    }
    if analysis.meta.skipped_files > 0 {
        meta["skipped_files"] = serde_json::json!(analysis.meta.skipped_files);
    }
    if !analysis.meta.tag_files.is_empty() {
        let mut tag_files = serde_json::Map::new();
        for (key, info) in &analysis.meta.tag_files {
            let mut entry = serde_json::json!({
                "files": info.files,
                "file_count": info.file_count,
            });
            if info.tests_only {
                entry["tests_only"] = serde_json::json!(true);
            }
            tag_files.insert(key.clone(), entry);
        }
        meta["tag_files"] = serde_json::Value::Object(tag_files);
    }
    if !analysis.meta.test_only_tags.is_empty() {
        meta["test_only_tags"] = serde_json::json!(analysis.meta.test_only_tags);
    }
    if analysis.meta.eval_calls > 0 {
        meta["eval_calls"] = serde_json::json!(analysis.meta.eval_calls);
    }

    serde_json::json!({
        "schema_version": analysis.version,
        "analyzed_at": analysis.analyzed_at,
        "source": {
            "filesystem": analysis.source.filesystem,
            "network": analysis.source.network,
            "child_process": analysis.source.child_process,
            "environment_vars": analysis.source.environment_vars,
            "eval": analysis.source.eval,
            "native_bindings": analysis.source.native_bindings,
            "crypto": analysis.source.crypto,
            "shell": analysis.source.shell,
            "web_socket": analysis.source.web_socket,
            "dynamic_require": analysis.source.dynamic_require,
        },
        "supply_chain": supply_chain,
        "manifest": {
            "git_dependency": analysis.manifest.git_dependency,
            "http_dependency": analysis.manifest.http_dependency,
            "wildcard_dependency": analysis.manifest.wildcard_dependency,
            "copyleft_license": analysis.manifest.copyleft_license,
            "no_license": analysis.manifest.no_license,
            "custom_license": analysis.manifest.custom_license,
        },
        "meta": meta,
    })
}

fn emit_list_json(
    success: bool,
    selector: &str,
    undecided: usize,
    packages: Vec<serde_json::Value>,
    expectation: Option<ExpectConstraint>,
) {
    let mut envelope = serde_json::json!({
        "success": success,
        "selector": selector,
        "count": packages.len(),
        "undecided": undecided,
        "packages": packages,
    });
    if let Some(constraint) = expectation {
        envelope["expect"] = serde_json::json!(constraint.to_string());
    }
    if !success {
        envelope["error_code"] = serde_json::json!("expectation_failed");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".into())
    );
}

fn emit_count_format_json(
    success: bool,
    selector: &str,
    count: usize,
    undecided: usize,
    expectation: Option<ExpectConstraint>,
) {
    let mut envelope = serde_json::json!({
        "success": success,
        "selector": selector,
        "count": count,
        "undecided": undecided,
    });
    if let Some(constraint) = expectation {
        envelope["expect"] = serde_json::json!(constraint.to_string());
    }
    if !success {
        envelope["error_code"] = serde_json::json!("expectation_failed");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".into())
    );
}

fn query_assertion_result(
    expectation: Option<ExpectConstraint>,
    matched: usize,
    undecided: usize,
    selector: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let Some(constraint) = expectation else {
        return Ok(());
    };
    if constraint.is_satisfied(matched, undecided) {
        return Ok(());
    }
    if json_output {
        return Err(LpmError::ExitCode(1));
    }
    if undecided > 0 {
        return Err(LpmError::Query(format!(
            "assertion failed: expected {constraint} for selector '{selector}', got {matched} matched and {undecided} undecided",
        )));
    }
    Err(LpmError::Query(format!(
        "assertion failed: expected {constraint} for selector '{selector}', got {matched} matched",
    )))
}

fn require_complete_analysis(inventory: &PackageInventory) -> Result<(), LpmError> {
    for (package, analysis) in inventory.discovery.packages.iter().zip(&inventory.analyses) {
        let reason = match analysis {
            None => Some("package source is missing or unreadable"),
            Some(analysis) if analysis.meta.limit_reached => Some("source scan limit was reached"),
            Some(analysis) if analysis.meta.input_incomplete => {
                Some("source input could not be read")
            }
            Some(analysis) if analysis.meta.unparsed_files > 0 => {
                Some("source syntax could not be analyzed")
            }
            Some(_) => None,
        };
        if let Some(reason) = reason {
            return Err(LpmError::Query(format!(
                "query analysis is incomplete for {}@{}: {reason}. Restore package sources or review unsupported inputs before rerunning the query.",
                package.name, package.version
            )));
        }
    }
    Ok(())
}

/// Count mode: show tag counts for all packages, grouped by severity tier.
fn run_count_mode(packages: &[PackageContext<'_>], json_output: bool) {
    let counts = count_all_tags(packages);

    if json_output {
        let mut counts_obj = serde_json::Map::new();
        for tc in &counts {
            counts_obj.insert(
                tc.pseudo_class
                    .display_name()
                    .trim_start_matches(':')
                    .to_string(),
                serde_json::json!(tc.count),
            );
        }
        let envelope = serde_json::json!({
            "success": true,
            "total": packages.len(),
            "counts": serde_json::Value::Object(counts_obj),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "  {} across {} packages\n",
        "Tag counts".bold(),
        packages.len().to_string().bold()
    );

    // Group by severity
    #[allow(clippy::type_complexity)]
    let tiers: [(Severity, &str, fn(&str) -> String); 4] = [
        (Severity::Critical, "Critical", |s: &str| s.red().bold()),
        (Severity::High, "High", |s: &str| s.yellow().bold()),
        (Severity::Medium, "Medium", |s: &str| s.cyan().bold()),
        (Severity::Info, "Info", |s: &str| s.dimmed()),
    ];

    for (severity, label, colorize) in &tiers {
        let tier_counts: Vec<_> = counts
            .iter()
            .filter(|tc| tc.pseudo_class.severity() == *severity)
            .collect();

        if tier_counts.is_empty() {
            continue;
        }

        println!("  · {}", colorize(label));

        // Find max label length for alignment
        let max_label_len = tier_counts
            .iter()
            .map(|tc| tc.pseudo_class.display_name().len())
            .max()
            .unwrap_or(0);

        for tc in &tier_counts {
            let display = tc.pseudo_class.display_name();
            let padding = max_label_len - display.len();
            let count_str = if tc.count > 0 {
                tc.count.to_string().bold().to_string()
            } else {
                "0".dimmed().to_string()
            };
            println!("    {}{:padding$}  {count_str}", display.dimmed(), "",);
        }
        println!();
    }
}

/// Collect active tag names from a package analysis (for verbose output).
fn collect_active_tags(analysis: &PackageAnalysis) -> Vec<String> {
    let mut tags = Vec::new();

    // Source tags
    if analysis.source.eval {
        tags.push("eval".into());
    }
    if analysis.source.network {
        tags.push("network".into());
    }
    if analysis.source.filesystem {
        tags.push("fs".into());
    }
    if analysis.source.shell {
        tags.push("shell".into());
    }
    if analysis.source.child_process {
        tags.push("child-process".into());
    }
    if analysis.source.native_bindings {
        tags.push("native".into());
    }
    if analysis.source.crypto {
        tags.push("crypto".into());
    }
    if analysis.source.dynamic_require {
        tags.push("dynamic-require".into());
    }
    if analysis.source.environment_vars {
        tags.push("env".into());
    }
    if analysis.source.web_socket {
        tags.push("ws".into());
    }

    // Supply chain tags
    if analysis.supply_chain.obfuscated {
        tags.push("obfuscated".into());
    }
    if analysis.supply_chain.possible_obfuscation {
        tags.push("possible-obfuscation".into());
    }
    if analysis.supply_chain.high_entropy_strings {
        tags.push("high-entropy".into());
    }
    if analysis.supply_chain.minified {
        tags.push("minified".into());
    }
    if analysis.supply_chain.telemetry {
        tags.push("telemetry".into());
    }
    if analysis.supply_chain.url_strings {
        tags.push("url-strings".into());
    }
    if analysis.supply_chain.trivial {
        tags.push("trivial".into());
    }
    if analysis.supply_chain.credential_exfiltration {
        tags.push("credential-exfiltration".into());
    }
    if analysis.supply_chain.encrypted_execution {
        tags.push("encrypted-execution".into());
    }
    if analysis.supply_chain.downloaded_execution {
        tags.push("downloaded-execution".into());
    }
    if analysis.supply_chain.destructive_filesystem {
        tags.push("destructive-filesystem".into());
    }
    if analysis.supply_chain.protestware {
        tags.push("protestware".into());
    }

    // Manifest tags
    if analysis.manifest.git_dependency {
        tags.push("git-dep".into());
    }
    if analysis.manifest.http_dependency {
        tags.push("http-dep".into());
    }
    if analysis.manifest.wildcard_dependency {
        tags.push("wildcard-dep".into());
    }
    if analysis.manifest.copyleft_license {
        tags.push("copyleft".into());
    }
    if analysis.manifest.no_license {
        tags.push("no-license".into());
    }
    if analysis.manifest.custom_license {
        tags.push("custom-license".into());
    }

    tags
}

#[derive(Default)]
struct ExternalPackageState {
    vulnerable_versions: HashMap<String, HashSet<String>>,
    /// For each discovered package, whether it is an LPM package that OSV
    /// flags through its own direct npm dependencies.
    vulnerable_through_dependencies: Vec<bool>,
    deprecated_versions: HashMap<String, HashSet<String>>,
}

impl ExternalPackageState {
    fn is_vulnerable(&self, index: usize, name: &str, version: &str) -> bool {
        self.vulnerable_versions
            .get(name)
            .is_some_and(|versions| versions.contains(version))
            || self
                .vulnerable_through_dependencies
                .get(index)
                .copied()
                .unwrap_or(false)
    }
}

struct ExternalLookupPairs {
    registry: Vec<(String, String)>,
    osv: Vec<(String, String)>,
}

fn collect_external_lookup_pairs(
    packages: &[crate::commands::audit::discovery::DiscoveredPackage],
    selected_indices: Option<&[usize]>,
    requirements: QueryDataRequirements,
) -> ExternalLookupPairs {
    let capacity = selected_indices.map_or(packages.len(), <[usize]>::len);
    let mut registry_seen = HashSet::with_capacity(capacity);
    let mut registry_pairs = Vec::with_capacity(capacity);
    let mut osv_seen = HashSet::with_capacity(capacity);
    let mut osv_pairs = Vec::with_capacity(capacity);

    let mut installed_npm: Option<HashSet<(&str, &str)>> = None;
    let mut visit_package = |index: usize| {
        let Some(package) = packages.get(index) else {
            return;
        };
        let (name, version) = (&package.name, &package.version);
        let is_lpm_package = name.starts_with("@lpm.dev/");
        if requirements.deprecations && registry_seen.insert((name.as_str(), version.as_str())) {
            registry_pairs.push((name.clone(), version.clone()));
        }
        if requirements.vulnerabilities {
            if !is_lpm_package {
                if osv_seen.insert((name.as_str(), version.as_str())) {
                    osv_pairs.push((name.clone(), version.clone()));
                }
            } else if selected_indices.is_some() {
                let retained_npm = installed_npm.get_or_insert_with(|| {
                    packages
                        .iter()
                        .filter(|pkg| !pkg.name.starts_with("@lpm.dev/"))
                        .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
                        .collect()
                });
                for (dep_name, dep_version) in &package.dependencies {
                    if !dep_name.starts_with("@lpm.dev/")
                        && retained_npm.contains(&(dep_name.as_str(), dep_version.as_str()))
                        && osv_seen.insert((dep_name.as_str(), dep_version.as_str()))
                    {
                        osv_pairs.push((dep_name.clone(), dep_version.clone()));
                    }
                }
            }
        }
    };

    if let Some(indices) = selected_indices {
        for &index in indices {
            visit_package(index);
        }
    } else {
        for index in 0..packages.len() {
            visit_package(index);
        }
    }

    ExternalLookupPairs {
        registry: registry_pairs,
        osv: osv_pairs,
    }
}

/// Which installed versions are vulnerable or deprecated. OSV answers for npm
/// packages; an `@lpm.dev` package is vulnerable when OSV flags an npm
/// package it depends on directly, at the installed version.
async fn load_external_package_state(
    client: &RegistryClient,
    project_dir: &Path,
    packages: &[crate::commands::audit::discovery::DiscoveredPackage],
    selected_indices: Option<&[usize]>,
    requirements: QueryDataRequirements,
    json_output: bool,
) -> Result<ExternalPackageState, LpmError> {
    if !requirements.vulnerabilities && !requirements.deprecations {
        return Ok(ExternalPackageState::default());
    }

    let ExternalLookupPairs {
        registry: registry_pairs,
        osv: osv_pairs,
    } = collect_external_lookup_pairs(packages, selected_indices, requirements);

    let registry_future = load_registry_package_state(
        client,
        project_dir,
        &registry_pairs,
        requirements,
        json_output,
    );
    let osv_future = async {
        if osv_pairs.is_empty() {
            Ok(HashMap::new())
        } else {
            crate::commands::audit::query_vulnerable_versions(&osv_pairs).await
        }
    };
    let (mut state, osv_vulnerable_versions) = tokio::try_join!(registry_future, osv_future)?;
    state.vulnerable_through_dependencies =
        crate::commands::audit::lpm_packages_with_vulnerable_dependencies(
            packages,
            &osv_vulnerable_versions,
        );
    for (name, versions) in osv_vulnerable_versions {
        state
            .vulnerable_versions
            .entry(name)
            .or_default()
            .extend(versions);
    }
    Ok(state)
}

async fn load_registry_package_state(
    client: &RegistryClient,
    project_dir: &Path,
    packages: &[(String, String)],
    requirements: QueryDataRequirements,
    json_output: bool,
) -> Result<ExternalPackageState, LpmError> {
    if packages.is_empty() {
        return Ok(ExternalPackageState::default());
    }

    let mut seen_names = HashSet::with_capacity(packages.len());
    let mut names = Vec::with_capacity(packages.len());
    for (name, _) in packages {
        if seen_names.insert(name.as_str()) {
            names.push(name.clone());
        }
    }
    let lpm_names = names
        .iter()
        .filter(|name| name.starts_with("@lpm.dev/"))
        .cloned()
        .collect::<Vec<_>>();
    let lpm_pairs = packages
        .iter()
        .filter(|(name, _)| name.starts_with("@lpm.dev/"))
        .cloned()
        .collect::<Vec<_>>();
    let context = crate::commands::registry_reads::prepare_routed_read_context(
        client,
        project_dir,
        &names,
        json_output,
    )?;
    let mut metadata = if lpm_names.is_empty() {
        HashMap::new()
    } else {
        context
            .client
            .batch_metadata_deep_with_release_age_packages_and_package_specs(
                &lpm_names,
                &[],
                false,
                &lpm_pairs,
                None,
            )
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "registry metadata required by query could not be loaded: {error}"
                ))
            })?
    };
    let npm_names = names
        .into_iter()
        .filter(|name| !name.starts_with("@lpm.dev/"))
        .collect::<Vec<_>>();
    if !npm_names.is_empty() {
        let routed = futures::stream::iter(npm_names.iter().map(|name| {
            let context = &context;
            async move {
                let (_, metadata) =
                    crate::commands::registry_reads::fetch_routed_package_metadata(context, name)
                        .await?;
                Ok::<_, LpmError>((name.clone(), metadata))
            }
        }))
        .buffer_unordered(16)
        .try_collect::<HashMap<_, _>>()
        .await?;
        metadata.extend(routed);
    }

    let mut state = ExternalPackageState::default();
    for (name, version) in packages {
        let package_metadata = metadata.get(name).ok_or_else(|| {
            LpmError::Network(format!(
                "registry metadata response omitted package {name}; query results would be incomplete"
            ))
        })?;
        let version_metadata = package_metadata.version(version).ok_or_else(|| {
            LpmError::Network(format!(
                "registry metadata for {name} does not include installed version {version}; query results would be incomplete"
            ))
        })?;
        if requirements.deprecations
            && registry_deprecation_is_active(version_metadata.deprecated.as_ref())
        {
            state
                .deprecated_versions
                .entry(name.clone())
                .or_default()
                .insert(version.clone());
        }
    }
    Ok(state)
}

fn registry_deprecation_is_active(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::String(message)) => !message.trim().is_empty(),
        Some(value) => !value.is_null(),
        None => false,
    }
}

/// Read direct dependencies from the root package.json.
fn read_root_dependencies(project_dir: &Path) -> Result<HashSet<String>, LpmError> {
    let path = project_dir.join("package.json");
    let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            LpmError::PackageJson(format!(
                "cannot read query root dependencies from {}: {error}",
                path.display()
            ))
        })?;
    let mut dependencies = HashSet::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(entries) = parsed.get(section).and_then(serde_json::Value::as_object) {
            dependencies.extend(entries.keys().cloned());
        }
    }
    Ok(dependencies)
}

/// What a query read from each package's files, indexed like the
/// inventory's packages; empty when the query didn't ask for that fact.
#[derive(Default)]
struct PackageDiskState {
    has_scripts: Vec<Option<bool>>,
    is_built: Vec<Option<bool>>,
    skill_names: Vec<Vec<String>>,
}

impl PackageDiskState {
    fn has_scripts(&self, index: usize) -> Option<bool> {
        self.has_scripts.get(index).copied().flatten()
    }

    fn is_built(&self, index: usize) -> Option<bool> {
        self.is_built.get(index).copied().flatten()
    }

    fn skills(&self, index: usize) -> Option<&[String]> {
        self.skill_names.get(index).map(Vec::as_slice)
    }
}

/// The facts one package's files gave.
struct PackageDiskFacts {
    has_scripts: Option<bool>,
    is_built: Option<bool>,
    skill_names: Vec<String>,
}

fn load_package_disk_state(
    inventory: &PackageInventory,
    lpm_root: Option<&lpm_common::LpmRoot>,
    baseline_index: Option<&crate::commands::audit::inventory::ProjectV2BaselineIndex>,
    requirements: QueryDataRequirements,
) -> Result<PackageDiskState, LpmError> {
    use rayon::prelude::*;

    let count = inventory.discovery.packages.len();
    let mut state = PackageDiskState::default();
    if requirements.scripts {
        state.has_scripts.resize(count, None);
    }
    if requirements.built {
        state.is_built.resize(count, None);
    }
    if requirements.skills {
        state.skill_names.resize(count, Vec::new());
    }
    let project_root =
        crate::commands::audit::inventory::open_project_root(&inventory.discovery.project_root)
            .ok();
    let inspect_one = |package: &crate::commands::audit::discovery::DiscoveredPackage| -> Result<PackageDiskFacts, LpmError> {
        let directory = crate::commands::audit::inventory::open_package_source_directory(
            project_root.as_ref(),
            package,
            lpm_root,
            baseline_index,
        )
        .map_err(|error| {
            LpmError::Query(format!(
                "query disk state is incomplete for {}@{}: {error}",
                package.name, package.version
            ))
        })?;
        let has_scripts = if requirements.scripts {
            Some(check_has_lifecycle_scripts(&directory).map_err(|error| {
                LpmError::Query(format!(
                    "cannot read scripts for {}@{}: {}",
                    package.name,
                    package.version,
                    query_error_detail(&error)
                ))
            })?)
        } else {
            None
        };
        let is_built = if requirements.built {
            Some(has_regular_build_marker(&directory)?)
        } else {
            None
        };
        let skill_names = if requirements.skills {
            crate::dependency_skills::skill_directory_names(&directory).map_err(|error| {
                LpmError::Query(format!(
                    "cannot read skills for {}@{}: {error}",
                    package.name, package.version
                ))
            })?
        } else {
            Vec::new()
        };
        Ok(PackageDiskFacts {
            has_scripts,
            is_built,
            skill_names,
        })
    };
    let mut record = |index: usize, facts: PackageDiskFacts| {
        if requirements.scripts {
            state.has_scripts[index] = facts.has_scripts;
        }
        if requirements.built {
            state.is_built[index] = facts.is_built;
        }
        if requirements.skills {
            state.skill_names[index] = facts.skill_names;
        }
    };

    if count >= 4 {
        let failed = std::sync::atomic::AtomicBool::new(false);
        let results: Vec<Option<Result<PackageDiskFacts, LpmError>>> = inventory
            .discovery
            .packages
            .par_iter()
            .map(|package| {
                if failed.load(std::sync::atomic::Ordering::Acquire) {
                    return None;
                }
                let result = inspect_one(package);
                if result.is_err() {
                    failed.store(true, std::sync::atomic::Ordering::Release);
                }
                Some(result)
            })
            .collect();
        for (index, result) in results.into_iter().enumerate() {
            let facts = match result {
                Some(outcome) => outcome?,
                None => inspect_one(&inventory.discovery.packages[index])?,
            };
            record(index, facts);
        }
    } else {
        for (index, package) in inventory.discovery.packages.iter().enumerate() {
            record(index, inspect_one(package)?);
        }
    }
    Ok(state)
}

/// Best-effort display enrichment for matched rows when the selector itself did
/// not require scripts or build markers. Never fails the query on unreadable
/// optional display state.
fn enrich_disk_state_for_display(
    state: &mut PackageDiskState,
    inventory: &PackageInventory,
    matched_indices: &[usize],
    lpm_root: Option<&lpm_common::LpmRoot>,
    baseline_index: Option<&crate::commands::audit::inventory::ProjectV2BaselineIndex>,
    requirements: QueryDataRequirements,
) {
    use rayon::prelude::*;

    let count = inventory.discovery.packages.len();
    if requirements.scripts && state.has_scripts.len() < count {
        state.has_scripts.resize(count, None);
    }
    if requirements.built && state.is_built.len() < count {
        state.is_built.resize(count, None);
    }
    let project_root =
        crate::commands::audit::inventory::open_project_root(&inventory.discovery.project_root)
            .ok();
    let inspect_one = |index: usize| -> (usize, Option<bool>, Option<bool>) {
        let package = &inventory.discovery.packages[index];
        let Ok(directory) = crate::commands::audit::inventory::open_package_source_directory(
            project_root.as_ref(),
            package,
            lpm_root,
            baseline_index,
        ) else {
            return (index, None, None);
        };
        let has_scripts = requirements
            .scripts
            .then(|| check_has_lifecycle_scripts(&directory).ok())
            .flatten();
        let is_built = requirements
            .built
            .then(|| has_regular_build_marker(&directory).ok())
            .flatten();
        (index, has_scripts, is_built)
    };

    let enriched: Vec<_> = if matched_indices.len() >= 4 {
        matched_indices
            .par_iter()
            .copied()
            .map(inspect_one)
            .collect()
    } else {
        matched_indices.iter().copied().map(inspect_one).collect()
    };
    for (index, has_scripts, is_built) in enriched {
        if requirements.scripts {
            state.has_scripts[index] = has_scripts;
        }
        if requirements.built {
            state.is_built[index] = is_built;
        }
    }
}

struct LifecycleScriptManifest {
    scripts: Option<serde_json::Value>,
    gypfile: Option<serde_json::Value>,
}

impl<'de> serde::Deserialize<'de> for LifecycleScriptManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LifecycleScriptManifest;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut scripts = None;
                let mut gypfile = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "scripts" => scripts = Some(map.next_value()?),
                        "gypfile" => gypfile = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(LifecycleScriptManifest { scripts, gypfile })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// What went wrong reading a dependency's own files, without a second
/// "query error:" when the cause was already one.
fn query_error_detail(error: &LpmError) -> std::borrow::Cow<'_, str> {
    match error {
        LpmError::Query(message) => std::borrow::Cow::Borrowed(message),
        error => std::borrow::Cow::Owned(error.to_string()),
    }
}

fn check_has_lifecycle_scripts(package_dir: &cap_std::fs::Dir) -> Result<bool, LpmError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = package_dir.open_with("package.json", &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(LpmError::Query("package.json is not a regular file".into()));
    }
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        file.into_std(),
        Path::new("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        metadata.len(),
    )?;
    let parsed: LifecycleScriptManifest =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map_err(|error| LpmError::Query(format!("invalid package.json: {error}")))?;
    let scripts = parsed
        .scripts
        .as_ref()
        .and_then(serde_json::Value::as_object);
    let names_one = scripts.is_some_and(|scripts| {
        LIFECYCLE_SCRIPTS
            .iter()
            .any(|phase| scripts.contains_key(*phase))
    });
    if names_one {
        return Ok(true);
    }
    let install = scripts
        .and_then(|s| s.get("install"))
        .and_then(serde_json::Value::as_str);
    let preinstall = scripts
        .and_then(|s| s.get("preinstall"))
        .and_then(serde_json::Value::as_str);
    let gypfile = parsed.gypfile.as_ref().and_then(serde_json::Value::as_bool);
    Ok(
        lpm_security::native_build::scripts_leave_install_to_binding_gyp(
            install, preinstall, gypfile,
        ) && has_regular_file(package_dir, lpm_security::native_build::BINDING_GYP)?,
    )
}

fn has_regular_file(package_dir: &cap_std::fs::Dir, name: &str) -> Result<bool, LpmError> {
    match package_dir.symlink_metadata(name) {
        Ok(metadata) => Ok(metadata.is_file() && !metadata.is_symlink()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn has_regular_build_marker(package_dir: &cap_std::fs::Dir) -> Result<bool, LpmError> {
    has_regular_file(package_dir, BUILD_MARKER)
}

/// Output matching packages as a Mermaid dependency subgraph.
fn output_mermaid(
    matched_indices: &[usize],
    all_packages: &[lpm_lockfile::LockedPackage],
    selector_str: &str,
) {
    let (nodes, edges) = mermaid_graph(matched_indices, all_packages);

    println!("graph TD");
    println!("    %% lpm query \"{}\"", selector_str);
    for index in nodes {
        let package = &all_packages[index];
        let instance_suffix = package
            .instance_id
            .map(|instance_id| format!("\\n{}", &instance_id.to_string()[..12]))
            .unwrap_or_default();
        println!(
            "    n{index}[\"{}@{}{}\"]",
            package.name, package.version, instance_suffix
        );
    }
    for (from, to) in edges {
        println!("    n{from} --> n{to}");
    }
    if !matched_indices.is_empty() {
        let ids = matched_indices
            .iter()
            .map(|index| format!("n{index}"))
            .collect::<Vec<_>>();
        println!("    style {} fill:#f96,stroke:#333", ids.join(","));
    }
}

/// The packages and edges of the Mermaid subgraph around `matched_indices`:
/// each edge touching a matched package, by index into `all_packages`, both
/// sorted.
fn mermaid_graph(
    matched_indices: &[usize],
    all_packages: &[lpm_lockfile::LockedPackage],
) -> (Vec<usize>, Vec<(usize, usize)>) {
    let key_by_instance: HashMap<_, _> = all_packages
        .iter()
        .enumerate()
        .filter_map(|(index, package)| package.instance_id.map(|id| (id, index)))
        .collect();
    let mut keys_by_coords: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (index, package) in all_packages.iter().enumerate() {
        keys_by_coords
            .entry((&package.name, &package.version))
            .or_default()
            .push(index);
    }
    let matched: HashSet<usize> = matched_indices.iter().copied().collect();
    let mut nodes = matched.clone();
    let mut edges = HashSet::new();
    for (index, package) in all_packages.iter().enumerate() {
        let exact_targets = package
            .dependency_targets
            .values()
            .chain(package.peer_targets.values())
            .filter_map(|instance_id| key_by_instance.get(instance_id).copied())
            .collect::<Vec<_>>();
        let records_exact_targets =
            !package.dependency_targets.is_empty() || !package.peer_targets.is_empty();
        let targets = if !records_exact_targets {
            package
                .dependencies
                .iter()
                .filter_map(|dependency| {
                    let at = dependency.rfind('@')?;
                    keys_by_coords
                        .get(&(&dependency[..at], &dependency[at + 1..]))
                        .and_then(|indices| indices.first().copied())
                })
                .collect::<Vec<_>>()
        } else {
            exact_targets
        };
        for target in targets {
            if matched.contains(&index) || matched.contains(&target) {
                nodes.insert(index);
                nodes.insert(target);
                edges.insert((index, target));
            }
        }
    }
    let mut nodes = nodes.into_iter().collect::<Vec<_>>();
    nodes.sort_unstable();
    let mut edges = edges.into_iter().collect::<Vec<_>>();
    edges.sort_unstable();

    (nodes, edges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_security::behavioral::manifest::ManifestTags;
    use lpm_security::behavioral::source::SourceTags;
    use lpm_security::behavioral::supply_chain::SupplyChainTags;
    use lpm_security::behavioral::{AnalysisMeta, PackageAnalysis};

    fn make_analysis(source: SourceTags) -> PackageAnalysis {
        PackageAnalysis {
            version: lpm_security::behavioral::SCHEMA_VERSION,
            analyzed_at: "T00:00:00Z".into(),
            source,
            supply_chain: SupplyChainTags::default(),
            manifest: ManifestTags::default(),
            meta: AnalysisMeta::default(),
        }
    }

    #[test]
    fn name_only_query_needs_no_filter_analysis_disk_or_external_state() {
        let selector = parse_selector("#plain-pkg").unwrap();

        let filter = QueryDataRequirements::for_filter(Some(&selector), false);
        assert_eq!(filter, QueryDataRequirements::default());

        let human_display =
            QueryDataRequirements::for_display(false, false, false, QueryFormat::List);
        assert!(human_display.analysis);
        assert!(human_display.scripts);
        assert!(human_display.built);
        assert!(!human_display.vulnerabilities);

        let count_display =
            QueryDataRequirements::for_display(false, false, false, QueryFormat::Count);
        assert_eq!(count_display, QueryDataRequirements::default());
    }

    #[test]
    fn high_selector_requires_script_and_vulnerability_state() {
        let selector = parse_selector(":not(:high)").unwrap();

        let requirements = QueryDataRequirements::for_filter(Some(&selector), false);

        assert!(requirements.analysis);
        assert!(requirements.scripts);
        assert!(requirements.vulnerabilities);
        assert!(!requirements.built);
        assert!(!requirements.deprecations);
    }

    #[test]
    fn count_mode_requires_only_counted_dynamic_state() {
        let requirements = QueryDataRequirements::for_filter(None, true);

        assert!(requirements.analysis);
        assert!(requirements.scripts);
        assert!(requirements.vulnerabilities);
        assert!(!requirements.built);
        assert!(!requirements.deprecations);
    }

    #[test]
    fn deprecated_selector_requires_registry_deprecation_state() {
        let selector = parse_selector(":deprecated").unwrap();

        let requirements = QueryDataRequirements::for_filter(Some(&selector), false);

        assert!(requirements.deprecations);
        assert!(!requirements.analysis);
        assert!(!requirements.scripts);
        assert!(!requirements.built);
        assert!(!requirements.vulnerabilities);
    }

    #[test]
    fn collect_active_tags_from_eval_network() {
        let analysis = make_analysis(SourceTags {
            eval: true,
            network: true,
            ..Default::default()
        });
        let tags = collect_active_tags(&analysis);
        assert!(tags.contains(&"eval".to_string()));
        assert!(tags.contains(&"network".to_string()));
        assert!(!tags.contains(&"shell".to_string()));
    }

    #[test]
    fn collect_active_tags_empty_analysis() {
        let analysis = make_analysis(SourceTags::default());
        let tags = collect_active_tags(&analysis);
        assert!(tags.is_empty());
    }

    #[test]
    fn collect_active_tags_all_source_tags() {
        let analysis = make_analysis(SourceTags {
            eval: true,
            network: true,
            filesystem: true,
            shell: true,
            child_process: true,
            native_bindings: true,
            crypto: true,
            dynamic_require: true,
            environment_vars: true,
            web_socket: true,
        });
        let tags = collect_active_tags(&analysis);
        assert_eq!(tags.len(), 10);
    }

    #[test]
    fn read_root_deps_from_package_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"react":"^18.0.0","lodash":"^4.17.0"},"devDependencies":{"jest":"^29.0.0"}}"#,
        )
        .unwrap();

        let deps = read_root_dependencies(dir.path()).unwrap();
        assert!(deps.contains("react"));
        assert!(deps.contains("lodash"));
        assert!(deps.contains("jest"));
        assert_eq!(deps.len(), 3);
    }

    #[test]
    fn read_root_deps_rejects_missing_package_json() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_root_dependencies(dir.path()).is_err());
    }

    #[test]
    fn check_lifecycle_scripts_detects_postinstall() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"postinstall":"node setup.js","test":"jest"}}"#,
        )
        .unwrap();

        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).unwrap());
    }

    #[test]
    fn check_lifecycle_scripts_counts_the_build_a_binding_gyp_implies() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"native"}"#).unwrap();
        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        assert!(!check_has_lifecycle_scripts(&package_dir).unwrap());

        std::fs::write(dir.path().join("binding.gyp"), "{}").unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).unwrap());

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"native","gypfile":false}"#,
        )
        .unwrap();
        assert!(!check_has_lifecycle_scripts(&package_dir).unwrap());
    }

    #[test]
    fn check_lifecycle_scripts_no_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"test":"jest","start":"node ."}}"#,
        )
        .unwrap();

        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        assert!(!check_has_lifecycle_scripts(&package_dir).unwrap());
    }

    #[test]
    fn check_lifecycle_scripts_rejects_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).is_err());
    }

    #[test]
    fn check_lifecycle_scripts_rejects_malformed_or_non_object_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        std::fs::write(dir.path().join("package.json"), "{not json").unwrap();
        assert_eq!(
            check_has_lifecycle_scripts(&package_dir)
                .unwrap_err()
                .error_code(),
            "query",
            "a dependency's broken manifest makes the query incomplete"
        );

        std::fs::write(dir.path().join("package.json"), "[]").unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).is_err());

        std::fs::write(dir.path().join("package.json"), "\u{00A0}{}").unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).is_err());
    }

    #[test]
    fn check_lifecycle_scripts_uses_last_wins_on_duplicate_keys() {
        let dir = tempfile::tempdir().unwrap();
        let package_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"test":"echo 1"},"scripts":{"postinstall":"echo hi"}}"#,
        )
        .unwrap();
        assert!(check_has_lifecycle_scripts(&package_dir).unwrap());

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"postinstall":"echo hi"},"scripts":{"test":"echo 1"}}"#,
        )
        .unwrap();
        assert!(!check_has_lifecycle_scripts(&package_dir).unwrap());
    }

    #[test]
    fn mermaid_draws_no_edge_to_a_stand_in_for_a_removed_exact_target() {
        let instance = |n: u8| lpm_common::PackageInstanceId::parse(&format!("{n:064x}")).unwrap();
        let parent = lpm_lockfile::LockedPackage {
            name: "parent".to_string(),
            version: "1.0.0".to_string(),
            instance_id: Some(instance(1)),
            dependencies: vec!["child@1.0.0".to_string()],
            dependency_targets: std::collections::BTreeMap::from([(
                "child".to_string(),
                instance(9),
            )]),
            ..Default::default()
        };
        let other_child = lpm_lockfile::LockedPackage {
            name: "child".to_string(),
            version: "1.0.0".to_string(),
            instance_id: Some(instance(2)),
            ..Default::default()
        };

        let (nodes, edges) = mermaid_graph(&[0], &[parent, other_child]);

        assert_eq!(nodes, [0]);
        assert!(edges.is_empty(), "{edges:?}");
    }

    #[test]
    fn graph_query_preserves_distinct_rows_sharing_the_same_path_key() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let mut discovery = DiscoveryResult::nothing_installed(std::path::PathBuf::from("."));
        discovery.manager = ManagerKind::Yarn;
        discovery.is_degraded = false;
        discovery.is_yarn_pnp = true;
        discovery.packages = vec![
            DiscoveredPackage {
                name: "parent".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/parent".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::OsvOnly,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![
                    ("foo".into(), "1.0.0".into()),
                    ("foo".into(), "2.0.0".into()),
                ],
            },
            DiscoveredPackage {
                name: "foo".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/foo".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::OsvOnly,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            },
            DiscoveredPackage {
                name: "foo".into(),
                version: "2.0.0".into(),
                instance_id: None,
                path: "node_modules/foo".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::OsvOnly,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            },
        ];
        let inv = PackageInventory {
            analyses: vec![None; 3],
            source_paths: vec![None; 3],
            not_installed: vec![false; 3],
            baseline_index: None,
            discovery,
        };
        let disk_state = PackageDiskState::default();
        let external_state = ExternalPackageState::default();
        let empty = HashSet::new();

        let sel_v1 = parse_selector("* > #foo@1.0.0").unwrap();
        let (matched_v1, _) = evaluate_selector_matches(
            &inv,
            false,
            &sel_v1,
            true,
            QueryDataRequirements::default(),
            &disk_state,
            &external_state,
            &empty,
            &empty,
        );
        assert_eq!(matched_v1, vec![1]);

        let sel_v2 = parse_selector("* > #foo@2.0.0").unwrap();
        let (matched_v2, _) = evaluate_selector_matches(
            &inv,
            false,
            &sel_v2,
            true,
            QueryDataRequirements::default(),
            &disk_state,
            &external_state,
            &empty,
            &empty,
        );
        assert_eq!(matched_v2, vec![2]);
    }

    #[test]
    fn analysis_to_json_preserves_evidence_tag_files_and_coverage_fields_in_snake_case() {
        use lpm_security::behavioral::{OversizedSourceFileEvidence, SourceEvidence, TagFiles};

        let mut analysis = make_analysis(SourceTags {
            eval: true,
            ..Default::default()
        });
        analysis.meta.evidence.push(SourceEvidence {
            rule_id: "eval".into(),
            path: "index.js".into(),
            line: Some(1),
            column: Some(10),
            excerpt: Some("eval('1+1')".into()),
            reason: "direct eval call".into(),
            file_context: "runtime".into(),
            sampled: true,
            heuristic_score: Some(0.9),
        });
        analysis
            .meta
            .oversized_source_files
            .push(OversizedSourceFileEvidence {
                path: "bundle.min.js".into(),
                size_bytes: 2_000_000,
                sample_bytes_scanned: 65_536,
                signals: vec!["eval".into()],
                url_domains: vec!["example.com".into()],
                minified_filename: true,
            });
        analysis.meta.sampled_files = 1;
        analysis.meta.skipped_files = 2;
        analysis.meta.tag_files.insert(
            "eval".into(),
            TagFiles {
                files: vec!["index.js".into()],
                file_count: 1,
                tests_only: false,
            },
        );

        let json = analysis_to_json(&analysis);
        assert_eq!(json["meta"]["evidence"][0]["rule_id"], "eval");
        assert_eq!(json["meta"]["evidence"][0]["file_context"], "runtime");
        assert_eq!(json["meta"]["evidence"][0]["sampled"], true);
        assert_eq!(
            json["meta"]["oversized_source_files"][0]["size_bytes"],
            2_000_000
        );
        assert_eq!(
            json["meta"]["oversized_source_files"][0]["minified_filename"],
            true
        );
        assert_eq!(json["meta"]["sampled_files"], 1);
        assert_eq!(json["meta"]["skipped_files"], 2);
        assert_eq!(json["meta"]["tag_files"]["eval"]["file_count"], 1);
        assert_eq!(json["meta"]["tag_files"]["eval"]["files"][0], "index.js");
    }

    #[test]
    fn subset_osv_lookup_includes_retained_lpm_deps_and_skips_uninstalled_optional_deps() {
        use crate::commands::audit::discovery::{DiscoveredPackage, ScanMode};

        let packages = vec![
            DiscoveredPackage {
                name: "@lpm.dev/test.wrapper".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/@lpm.dev/test.wrapper".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![
                    ("installed-dep".into(), "1.0.0".into()),
                    ("skipped-optional".into(), "2.0.0".into()),
                ],
            },
            DiscoveredPackage {
                name: "installed-dep".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/installed-dep".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            },
        ];

        let pairs = collect_external_lookup_pairs(
            &packages,
            Some(&[0]),
            QueryDataRequirements {
                vulnerabilities: true,
                ..Default::default()
            },
        );
        assert_eq!(
            pairs.osv,
            vec![("installed-dep".to_string(), "1.0.0".to_string())]
        );
    }
}
