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
    self, DepGraph, DepGraphEntry, PackageContext, PseudoClass, Selector, Severity, count_all_tags,
    matches_with_key, parse_selector,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

/// Lifecycle script phases to check for `has_scripts`.
const LIFECYCLE_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];

/// Build state marker filename (must match build.rs).
const BUILD_MARKER: &str = ".lpm-built";

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum QueryFormat {
    List,
    Mermaid,
}

impl fmt::Display for QueryFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::List => "list",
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
    fn for_request(
        selector: Option<&Selector>,
        count_mode: bool,
        json_output: bool,
        verbose: bool,
        format: QueryFormat,
    ) -> Self {
        let human_list = !count_mode && !json_output && format == QueryFormat::List;
        let verbose_json = !count_mode && json_output && verbose && format == QueryFormat::List;
        Self {
            analysis: count_mode
                || human_list
                || verbose_json
                || selector.is_some_and(|selector| {
                    selector_uses_pseudo_class(selector, |class| {
                        class.behavioral_policy().is_some()
                            || matches!(
                                class,
                                PseudoClass::Critical
                                    | PseudoClass::High
                                    | PseudoClass::Medium
                                    | PseudoClass::Info
                            )
                    })
                }),
            scripts: count_mode
                || human_list
                || verbose_json
                || selector.is_some_and(selector_needs_scripts),
            built: human_list
                || verbose_json
                || selector.is_some_and(|selector| {
                    selector_uses_pseudo_class(selector, |class| class == PseudoClass::Built)
                }),
            vulnerabilities: count_mode
                || verbose_json
                || selector.is_some_and(selector_needs_vulnerabilities),
            deprecations: selector.is_some_and(|selector| {
                selector_uses_pseudo_class(selector, |class| class == PseudoClass::Deprecated)
            }),
            skills: selector.is_some_and(Selector::uses_skills),
        }
    }

    fn needs_disk_state(self) -> bool {
        self.scripts || self.built || self.skills
    }
}

fn selector_needs_scripts(selector: &Selector) -> bool {
    selector_uses_pseudo_class(selector, |class| {
        matches!(class, PseudoClass::Scripts | PseudoClass::High)
    })
}

fn selector_needs_vulnerabilities(selector: &Selector) -> bool {
    selector_uses_pseudo_class(selector, |class| {
        matches!(class, PseudoClass::Vulnerable | PseudoClass::High)
    })
}

pub(crate) fn selector_uses_pseudo_class(
    selector: &Selector,
    predicate: impl Copy + Fn(PseudoClass) -> bool,
) -> bool {
    match selector {
        Selector::PseudoClass(class) => predicate(*class),
        Selector::And(parts) | Selector::Or(parts) => parts
            .iter()
            .any(|part| selector_uses_pseudo_class(part, predicate)),
        Selector::Not(inner) => selector_uses_pseudo_class(inner, predicate),
        Selector::DirectChild { parent, child } => {
            selector_uses_pseudo_class(parent, predicate)
                || selector_uses_pseudo_class(child, predicate)
        }
        Selector::Id(_) | Selector::Skill(_) => false,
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
    if selector_uses_pseudo_class(&parsed, |class| class == PseudoClass::Malware) {
        return Err(
            "`:malware` needs a security verdict, which `lpm query` doesn't fetch; skills policies (`package.json > lpm > skills`) get verdicts once `skills.security-provider` is socket".into(),
        );
    }
    Ok(QuerySelector {
        raw: raw.to_owned(),
        parsed,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    selector: Option<QuerySelector>,
    count_mode: bool,
    json_output: bool,
    verbose: bool,
    assert_none: bool,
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
    let requirements = QueryDataRequirements::for_request(
        selector.as_ref(),
        count_mode,
        json_output,
        verbose,
        format,
    );
    // ── Pre-discovery (cheap, no store touch) ─────────────────────────
    //
    // Determine whether this is an LPM-managed project before paying
    // for the lock or the full inventory load. `discover` only reads
    // the project's lockfile — it never touches `~/.lpm/store/`.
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

    // ── Load inventory + lifecycle/build-state under the right lock ───
    //
    // For LPM projects, inventory and disk-state loading read package bytes
    // from the store. Keep both operations under the shared store lock so
    // they cannot race store cleanup.
    //
    // For non-LPM projects, neither slice touches the store; no lock.
    //
    // Maps use owned `String` keys (not `&str`) because the inventory
    // is built inside the closure and moves out, which would invalidate
    // borrows into `inv.discovery.packages`.
    let mut disk_state = PackageDiskState::default();

    let inv: PackageInventory = if is_lpm_project {
        let lpm_root_outer = lpm_common::LpmRoot::from_env()?;
        let lock_path = lpm_root_outer.store_lock();
        let lpm_root_inner = lpm_root_outer;
        lpm_common::with_shared_lock(lock_path, || {
            let mut inv = PackageInventory::from_discovery_with_options(
                pre_discovery,
                store_version,
                Some(&lpm_root_inner),
                requirements.analysis,
            );
            inv.retain_installed();
            if requirements.needs_disk_state() {
                disk_state = load_package_disk_state(
                    &inv,
                    Some(&lpm_root_inner),
                    inv.baseline_index.as_ref(),
                    requirements,
                )?;
            }
            Ok(inv)
        })?
    } else {
        let mut inv = PackageInventory::from_discovery_with_options(
            pre_discovery,
            store_version,
            None,
            requirements.analysis,
        );
        inv.retain_installed();
        if requirements.needs_disk_state() {
            disk_state = load_package_disk_state(&inv, None, None, requirements)?;
        }
        inv
    };

    if inv.discovery.packages.is_empty() {
        if count_mode {
            run_count_mode(&[], json_output);
        } else if json_output {
            println!("[]");
        } else if format == QueryFormat::Mermaid {
            output_mermaid(&[], &[], selector_str.unwrap_or_default());
        } else {
            install_ui::warn("No packages found");
        }
        return Ok(());
    }

    if requirements.analysis {
        require_complete_analysis(&inv)?;
    }
    let project_root = &inv.discovery.project_root;
    let needs_dependency_graph = selector
        .as_ref()
        .is_some_and(Selector::needs_dependency_graph)
        || format == QueryFormat::Mermaid;
    let uses_root_anchor = selector.as_ref().is_some_and(|selector| {
        selector_uses_pseudo_class(selector, |class| {
            matches!(class, PseudoClass::Root | PseudoClass::WorkspaceRoot)
        })
    });
    let root_dep_names = if needs_dependency_graph && uses_root_anchor && !is_lpm_project {
        read_root_dependencies(project_root)?
    } else {
        HashSet::new()
    };

    let external_state = if requirements.vulnerabilities || requirements.deprecations {
        load_external_package_state(
            client,
            project_root,
            &inv.discovery.packages,
            requirements,
            json_output,
        )
        .await?
    } else {
        ExternalPackageState::default()
    };
    let deprecated_versions = &external_state.deprecated_versions;

    let workspace_project_root = inv
        .discovery
        .workspace_root
        .as_ref()
        .map(|workspace| workspace.project_root.as_path());
    let is_workspace = workspace_project_root.is_some();
    let workspace_root_dep_names = if needs_dependency_graph
        && selector.as_ref().is_some_and(Selector::uses_workspace_root)
        && let Some(workspace_root) = workspace_project_root
    {
        read_root_dependencies(workspace_root)?
    } else {
        HashSet::new()
    };
    let workspace_root_instances: HashSet<_> = inv
        .discovery
        .workspace_root
        .as_ref()
        .into_iter()
        .flat_map(|workspace| workspace.lockfile.root_resolutions.values())
        .filter_map(|resolution| resolution.instance_id)
        .collect();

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
                is_vulnerable: external_state.is_vulnerable(index, &package.name, &package.version),
                is_deprecated: deprecated_versions
                    .get(&package.name)
                    .is_some_and(|versions| versions.contains(&package.version)),
                is_root: false,
                is_workspace_root_dep: false,
                skills: Some(disk_state.skills(index)),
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

    // ── Build PackageContexts ───────────────────────────────────────────

    let owned_graph_keys: Vec<String> = if is_lpm_project && needs_dependency_graph {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.analysis_key())
            .collect()
    } else {
        Vec::new()
    };
    let graph_keys: Vec<&str> = if is_lpm_project && needs_dependency_graph {
        owned_graph_keys.iter().map(String::as_str).collect()
    } else {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.path.as_str())
            .collect()
    };
    let display_paths: Vec<Cow<'_, str>> = inv
        .discovery
        .packages
        .iter()
        .zip(&inv.source_paths)
        .map(|(package, source_path)| {
            source_path.as_deref().map_or_else(
                || Cow::Borrowed(package.path.as_str()),
                Path::to_string_lossy,
            )
        })
        .collect();
    let pkg_contexts: Vec<PackageContext<'_>> = inv
        .discovery
        .packages
        .iter()
        .enumerate()
        .map(|(index, pkg)| PackageContext {
            name: &pkg.name,
            version: &pkg.version,
            path: display_paths[index].as_ref(),
            analysis: inv.analyses[index].as_deref(),
            has_scripts: disk_state.has_scripts(index),
            is_built: disk_state.is_built(index),
            is_vulnerable: external_state.is_vulnerable(index, &pkg.name, &pkg.version),
            is_deprecated: deprecated_versions
                .get(&pkg.name)
                .is_some_and(|versions| versions.contains(&pkg.version)),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(disk_state.skills(index)),
            skill: None,
            malware: None,
        })
        .collect();

    // Selector mode — filter packages by selector
    // ── Build dependency graph ──────────────────────────────────────────

    // For LPM projects with a lockfile, use name-based graph
    let lockfile = is_lpm_project
        .then(|| inv.discovery.retained_lpm_lockfile())
        .flatten();

    let dep_graph_entries: Vec<DepGraphEntry<'_>>;
    let mut dep_graph = if !needs_dependency_graph {
        DepGraph::empty()
    } else if let Some(lf) = lockfile {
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
        DepGraph::from_instances(&dep_graph_entries, &root_dep_names)
    };

    // Populate workspace root deps for :workspace-root combinator
    if needs_dependency_graph
        && is_workspace
        && (!workspace_root_dep_names.is_empty() || !workspace_root_instances.is_empty())
    {
        let ws_deps: HashSet<&str> = match dep_graph.key_mode {
            query::GraphKeyMode::Name => {
                // Name-keyed: workspace root deps are just the names
                workspace_root_dep_names
                    .iter()
                    .map(|s| s.as_str())
                    .collect()
            }
            query::GraphKeyMode::Path => {
                // Path-keyed: resolve names to top-level node_modules paths
                inv.discovery
                    .packages
                    .iter()
                    .filter(|p| {
                        workspace_root_dep_names.contains(&p.name)
                            && p.path == format!("node_modules/{}", p.name)
                    })
                    .map(|p| p.path.as_str())
                    .collect()
            }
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
    }

    if needs_dependency_graph && !is_workspace {
        dep_graph.set_workspace_root_deps(dep_graph.root_deps.clone());
    }

    // Build all_packages map for combinator matching
    let all_packages: HashMap<&str, PackageContext<'_>> = if needs_dependency_graph {
        graph_keys
            .iter()
            .copied()
            .zip(pkg_contexts.iter())
            .map(|(key, p)| {
                (
                    key,
                    PackageContext {
                        name: p.name,
                        version: p.version,
                        path: p.path,
                        analysis: p.analysis,
                        has_scripts: p.has_scripts,
                        is_built: p.is_built,
                        is_vulnerable: p.is_vulnerable,
                        is_deprecated: p.is_deprecated,
                        is_root: p.is_root,
                        is_workspace_root_dep: p.is_workspace_root_dep,
                        skills: p.skills,
                        skill: p.skill,
                        malware: p.malware,
                    },
                )
            })
            .collect()
    } else {
        HashMap::new()
    };

    // Match packages
    let matched: Vec<(usize, &PackageContext<'_>)> = pkg_contexts
        .iter()
        .enumerate()
        .zip(graph_keys.iter().copied())
        .filter_map(|((index, pkg), graph_key)| {
            matches_with_key(selector, pkg, graph_key, &dep_graph, &all_packages)
                .then_some((index, pkg))
        })
        .collect();

    // Output — Mermaid format
    if format == QueryFormat::Mermaid {
        if let Some(lf) = lockfile {
            let matched_indices = matched.iter().map(|(index, _)| *index).collect::<Vec<_>>();
            output_mermaid(&matched_indices, &lf.packages, selector_str);
            return query_assertion_result(assert_none, matched.len(), selector_str, false);
        }
        // For npm projects, Mermaid output is not yet supported
        // (would need to build edges from DiscoveredPackage deps)
        return Err(LpmError::Query(
            "Mermaid output is only supported for LPM-managed projects.".into(),
        ));
    }

    // Output — list (default) or JSON
    if json_output {
        let json_results: Vec<serde_json::Value> = matched
            .iter()
            .map(|(index, pkg)| {
                let mut obj = serde_json::json!({
                    "name": pkg.name,
                    "version": pkg.version,
                });
                if let Some(instance_id) = inv.discovery.packages[*index].instance_id {
                    obj["instanceId"] = serde_json::json!(instance_id.to_string());
                }
                if !pkg.path.is_empty() {
                    obj["path"] = serde_json::json!(pkg.path);
                }
                if requirements.skills {
                    obj["skills"] = serde_json::json!(pkg.skills);
                }
                if verbose {
                    if let Some(analysis) = pkg.analysis {
                        obj["analysis"] = serde_json::to_value(analysis).unwrap_or_default();
                    }
                    obj["hasScripts"] = serde_json::json!(pkg.has_scripts);
                    obj["isBuilt"] = serde_json::json!(pkg.is_built);
                    obj["isVulnerable"] = serde_json::json!(pkg.is_vulnerable);
                }
                obj
            })
            .collect();

        println!(
            "{}",
            serde_json::to_string_pretty(&json_results).unwrap_or_else(|_| "[]".into())
        );
    } else if matched.is_empty() {
        install_ui::warn_untrusted(&format!("No packages match {selector_str}"));
    } else {
        for (_, pkg) in &matched {
            let mut state_labels = Vec::new();

            if pkg.has_scripts {
                state_labels.push("scripts".to_string());
            }
            if pkg.is_built {
                state_labels.push("built".to_string());
            }

            let state_str = if state_labels.is_empty() {
                install_ui::field("")
            } else {
                install_ui::dim(&format!(" ({})", state_labels.join(", ")))
            };

            // Show path when it differs from the default (indicates a nested instance)
            let path_suffix =
                if !pkg.path.is_empty() && pkg.path != format!("node_modules/{}", pkg.name) {
                    install_ui::dim(&format!(" {}", pkg.path))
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

            if let Some(skills) = pkg.skills.filter(|skills| !skills.is_empty()) {
                println!(
                    "      {} {}",
                    install_ui::dim("skills:"),
                    install_ui::dim(&skills.join(", "))
                );
            }
            let tags = pkg.analysis.map(collect_active_tags).unwrap_or_default();
            if !tags.is_empty() {
                println!(
                    "      {} {}",
                    install_ui::dim("tags:"),
                    install_ui::dim(&tags.join(", "))
                );
            }
        }
        println!();
        install_ui::warn_untrusted(&format!(
            "{} {} matched {selector_str}",
            matched.len(),
            if matched.len() == 1 {
                "package"
            } else {
                "packages"
            }
        ));
    }

    query_assertion_result(assert_none, matched.len(), selector_str, json_output)
}

fn query_assertion_result(
    assert_none: bool,
    count: usize,
    selector: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    if !assert_none || count == 0 {
        return Ok(());
    }
    if json_output {
        return Err(LpmError::ExitCode(1));
    }
    Err(LpmError::Query(format!(
        "assertion failed: {count} package{} matched selector '{selector}'",
        if count == 1 { "" } else { "s" }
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
        let mut json_obj = serde_json::Map::new();
        for tc in &counts {
            json_obj.insert(
                tc.pseudo_class
                    .display_name()
                    .trim_start_matches(':')
                    .to_string(),
                serde_json::json!(tc.count),
            );
        }
        json_obj.insert("total".to_string(), serde_json::json!(packages.len()));
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::Value::Object(json_obj))
                .unwrap_or_else(|_| "{}".into())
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

/// Which installed versions are vulnerable or deprecated. OSV answers for npm
/// packages; an `@lpm.dev` package is vulnerable when OSV flags an npm
/// package it depends on directly, at the installed version.
async fn load_external_package_state(
    client: &RegistryClient,
    project_dir: &Path,
    packages: &[crate::commands::audit::discovery::DiscoveredPackage],
    requirements: QueryDataRequirements,
    json_output: bool,
) -> Result<ExternalPackageState, LpmError> {
    if !requirements.vulnerabilities && !requirements.deprecations {
        return Ok(ExternalPackageState::default());
    }

    let mut registry_seen = HashSet::with_capacity(packages.len());
    let mut registry_pairs = Vec::with_capacity(packages.len());
    let mut osv_seen = HashSet::with_capacity(packages.len());
    let mut osv_pairs = Vec::with_capacity(packages.len());
    for package in packages {
        let (name, version) = (&package.name, &package.version);
        let is_lpm_package = name.starts_with("@lpm.dev/");
        if requirements.deprecations && registry_seen.insert((name.as_str(), version.as_str())) {
            registry_pairs.push((name.clone(), version.clone()));
        }
        if requirements.vulnerabilities
            && !is_lpm_package
            && osv_seen.insert((name.as_str(), version.as_str()))
        {
            osv_pairs.push((name.clone(), version.clone()));
        }
    }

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
    has_scripts: Vec<bool>,
    is_built: Vec<bool>,
    skill_names: Vec<Vec<String>>,
}

impl PackageDiskState {
    fn has_scripts(&self, index: usize) -> bool {
        self.has_scripts.get(index).copied().unwrap_or(false)
    }

    fn is_built(&self, index: usize) -> bool {
        self.is_built.get(index).copied().unwrap_or(false)
    }

    fn skills(&self, index: usize) -> &[String] {
        self.skill_names.get(index).map_or(&[], Vec::as_slice)
    }
}

/// The facts one package's files gave.
struct PackageDiskFacts {
    has_scripts: bool,
    is_built: bool,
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
        state.has_scripts.resize(count, false);
    }
    if requirements.built {
        state.is_built.resize(count, false);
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
            check_has_lifecycle_scripts(&directory).map_err(|error| {
                LpmError::Query(format!(
                    "cannot read scripts for {}@{}: {}",
                    package.name,
                    package.version,
                    query_error_detail(&error)
                ))
            })?
        } else {
            false
        };
        let is_built = if requirements.built {
            has_regular_build_marker(&directory)?
        } else {
            false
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
    fn name_only_json_query_needs_no_external_or_disk_state() {
        let selector = parse_selector("#plain-pkg").unwrap();

        let requirements = QueryDataRequirements::for_request(
            Some(&selector),
            false,
            true,
            false,
            QueryFormat::List,
        );

        assert_eq!(requirements, QueryDataRequirements::default());
    }

    #[test]
    fn high_selector_requires_script_and_vulnerability_state() {
        let selector = parse_selector(":not(:high)").unwrap();

        let requirements = QueryDataRequirements::for_request(
            Some(&selector),
            false,
            true,
            false,
            QueryFormat::List,
        );

        assert!(requirements.scripts);
        assert!(requirements.vulnerabilities);
        assert!(!requirements.built);
        assert!(!requirements.deprecations);
    }

    #[test]
    fn count_mode_requires_only_counted_dynamic_state() {
        let requirements =
            QueryDataRequirements::for_request(None, true, true, false, QueryFormat::List);

        assert!(requirements.scripts);
        assert!(requirements.vulnerabilities);
        assert!(!requirements.built);
        assert!(!requirements.deprecations);
    }

    #[test]
    fn deprecated_selector_requires_registry_deprecation_state() {
        let selector = parse_selector(":deprecated").unwrap();

        let requirements = QueryDataRequirements::for_request(
            Some(&selector),
            false,
            true,
            false,
            QueryFormat::List,
        );

        assert!(requirements.deprecations);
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
}
