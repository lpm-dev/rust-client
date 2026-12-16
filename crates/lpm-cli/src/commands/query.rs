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
    self, DepGraph, DepGraphEntry, EvalCache, ExpectConstraint, PackageContext,
    PackageLockfileFacts, PackageManifestFacts, PackagePlatformFacts, PackageProvenanceFact,
    PackageScopeFacts, PseudoClass, QueryCapabilities, Selector, Severity, SourceKind, Truth,
    UnsupportedSelector, count_all_tags, evaluate_with_cache, evaluate_with_key, parse_selector,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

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
    .union(QueryCapabilities::WORKSPACE_ROOT)
    .union(QueryCapabilities::SCOPE)
    .union(QueryCapabilities::ATTRIBUTES)
    .union(QueryCapabilities::LOCKFILE_METADATA)
    .union(QueryCapabilities::MANIFEST_METADATA)
    .union(QueryCapabilities::TRUST);

const FROM_LOCKFILE_CAPABILITIES: QueryCapabilities = QueryCapabilities::IDENTITY
    .union(QueryCapabilities::ATTRIBUTES)
    .union(QueryCapabilities::SCOPE)
    .union(QueryCapabilities::LOCKFILE_METADATA)
    .union(QueryCapabilities::TRUST)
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
struct LockfileFieldRequirements {
    source_kind: bool,
    patched: bool,
    provenance: bool,
    signed: bool,
    integrity: bool,
    age: bool,
    size: bool,
    platform: bool,
    engine: bool,
    multi_version: bool,
    multi_instance: bool,
    multi_source: bool,
}

impl LockfileFieldRequirements {
    fn from_selector(selector: &Selector) -> Self {
        let mut req = Self::default();
        req.collect(selector);
        req
    }

    fn collect(&mut self, selector: &Selector) {
        match selector {
            Selector::PseudoClass(class) => match class {
                PseudoClass::Patched => self.patched = true,
                PseudoClass::Provenance => self.provenance = true,
                PseudoClass::Signed => self.signed = true,
                PseudoClass::Integrity => self.integrity = true,
                PseudoClass::Platform => self.platform = true,
                PseudoClass::MultiVersion => self.multi_version = true,
                PseudoClass::MultiInstance => self.multi_instance = true,
                PseudoClass::MultiSource => self.multi_source = true,
                _ => {}
            },
            Selector::SourceType(_) => self.source_kind = true,
            Selector::Provenance(_) => self.provenance = true,
            Selector::Age(_) => self.age = true,
            Selector::Size(_) => self.size = true,
            Selector::Platform(_) => self.platform = true,
            Selector::Engine { .. } => self.engine = true,
            Selector::And(parts) | Selector::Or(parts) | Selector::Is(parts) => {
                for part in parts {
                    self.collect(part);
                }
            }
            Selector::Not(inner) => self.collect(inner),
            Selector::DirectChild { parent, child } => {
                self.collect(parent);
                self.collect(child);
            }
            Selector::Id(_)
            | Selector::Attr(_)
            | Selector::Semver(_)
            | Selector::Script(_)
            | Selector::Domain(_)
            | Selector::TestOnly(_)
            | Selector::Skill(_) => {}
        }
    }

    fn any(self) -> bool {
        self.source_kind
            || self.patched
            || self.provenance
            || self.signed
            || self.integrity
            || self.age
            || self.size
            || self.platform
            || self.engine
            || self.multi_version
            || self.multi_instance
            || self.multi_source
    }

    fn without(self, already: Self) -> Self {
        Self {
            source_kind: self.source_kind && !already.source_kind,
            patched: self.patched && !already.patched,
            provenance: self.provenance && !already.provenance,
            signed: self.signed && !already.signed,
            integrity: self.integrity && !already.integrity,
            age: self.age && !already.age,
            size: self.size && !already.size,
            platform: self.platform && !already.platform,
            engine: self.engine && !already.engine,
            multi_version: self.multi_version && !already.multi_version,
            multi_instance: self.multi_instance && !already.multi_instance,
            multi_source: self.multi_source && !already.multi_source,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ScopeFieldRequirements {
    prod_dev: bool,
    optional: bool,
    peer: bool,
    direct: bool,
}

impl ScopeFieldRequirements {
    fn from_selector(selector: &Selector) -> Self {
        let mut req = Self::default();
        req.collect(selector);
        req
    }

    fn collect(&mut self, selector: &Selector) {
        match selector {
            Selector::PseudoClass(PseudoClass::Prod | PseudoClass::Dev) => self.prod_dev = true,
            Selector::PseudoClass(PseudoClass::Optional) => self.optional = true,
            Selector::PseudoClass(PseudoClass::Peer) => self.peer = true,
            Selector::PseudoClass(PseudoClass::Direct | PseudoClass::Transitive) => {
                self.direct = true;
            }
            Selector::And(parts) | Selector::Or(parts) | Selector::Is(parts) => {
                for part in parts {
                    self.collect(part);
                }
            }
            Selector::Not(inner) => self.collect(inner),
            Selector::DirectChild { parent, child } => {
                self.collect(parent);
                self.collect(child);
            }
            _ => {}
        }
    }

    fn any(self) -> bool {
        self.prod_dev || self.optional || self.peer || self.direct
    }

    fn without(self, already: Self) -> Self {
        Self {
            prod_dev: self.prod_dev && !already.prod_dev,
            optional: self.optional && !already.optional,
            peer: self.peer && !already.peer,
            direct: self.direct && !already.direct,
        }
    }

    fn into_lpm_scope_fields(self) -> crate::commands::manifest_metadata::graph::LpmScopeFields {
        crate::commands::manifest_metadata::graph::LpmScopeFields {
            prod_dev: self.prod_dev,
            optional: self.optional,
            peer: self.peer,
            direct: self.direct,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ManifestFieldRequirements {
    license: bool,
    private: bool,
    script_phases: bool,
    script_phases_includes_install: bool,
}

impl ManifestFieldRequirements {
    fn from_selector(selector: &Selector) -> Self {
        let mut req = Self::default();
        req.collect(selector);
        req
    }

    fn collect(&mut self, selector: &Selector) {
        match selector {
            Selector::Attr(attr) => match attr.name {
                lpm_security::query::AttrName::License => self.license = true,
                lpm_security::query::AttrName::Private => self.private = true,
                _ => {}
            },
            Selector::Script(phases) => {
                self.script_phases = true;
                if phases.iter().any(|phase| phase == "install") {
                    self.script_phases_includes_install = true;
                }
            }
            Selector::And(parts) | Selector::Or(parts) | Selector::Is(parts) => {
                for part in parts {
                    self.collect(part);
                }
            }
            Selector::Not(inner) => self.collect(inner),
            Selector::DirectChild { parent, child } => {
                self.collect(parent);
                self.collect(child);
            }
            _ => {}
        }
    }

    fn any(self) -> bool {
        self.license || self.private || self.script_phases
    }

    fn without(self, already: Self) -> Self {
        Self {
            license: self.license && !already.license,
            private: self.private && !already.private,
            script_phases: self.script_phases && !already.script_phases,
            script_phases_includes_install: self.script_phases_includes_install
                && !already.script_phases_includes_install,
        }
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
    scope_fields: ScopeFieldRequirements,
    lockfile_fields: LockfileFieldRequirements,
    manifest_fields: ManifestFieldRequirements,
    trust: bool,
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
                scope_fields: ScopeFieldRequirements::default(),
                lockfile_fields: LockfileFieldRequirements::default(),
                manifest_fields: ManifestFieldRequirements::default(),
                trust: false,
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
            scope_fields: if caps.contains(QueryCapabilities::SCOPE) {
                ScopeFieldRequirements::from_selector(selector)
            } else {
                ScopeFieldRequirements::default()
            },
            lockfile_fields: if caps.contains(QueryCapabilities::LOCKFILE_METADATA) {
                LockfileFieldRequirements::from_selector(selector)
            } else {
                LockfileFieldRequirements::default()
            },
            manifest_fields: if caps.contains(QueryCapabilities::MANIFEST_METADATA) {
                ManifestFieldRequirements::from_selector(selector)
            } else {
                ManifestFieldRequirements::default()
            },
            trust: caps.contains(QueryCapabilities::TRUST),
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
            scope_fields: ScopeFieldRequirements::default(),
            lockfile_fields: LockfileFieldRequirements::default(),
            manifest_fields: ManifestFieldRequirements::default(),
            trust: false,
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
            scope_fields: self.scope_fields.without(already.scope_fields),
            lockfile_fields: self.lockfile_fields.without(already.lockfile_fields),
            manifest_fields: self.manifest_fields.without(already.manifest_fields),
            trust: self.trust && !already.trust,
        }
    }

    fn needs_disk_state(self) -> bool {
        self.scripts || self.built || self.skills || self.manifest_fields.any()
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
    from_lockfile: bool,
) -> Result<(), LpmError> {
    debug_assert_ne!(
        count_mode,
        selector.is_some(),
        "clap requires a selector unless --count, and rejects both"
    );
    let store_version = lpm_store::StoreVersion::from_env();
    let (selector_raw, selector) = selector.map(QuerySelector::into_parts).unzip();
    let selector_str = selector_raw.as_deref();
    if from_lockfile
        && let Some(selector) = selector.as_ref()
        && let Some(unsupported) = selector.first_unsupported_capability(FROM_LOCKFILE_CAPABILITIES)
    {
        return Err(LpmError::Query(format!(
            "`{}` cannot be evaluated with `--from-lockfile` because it requires reading installed files or querying remote registries",
            unsupported.display_name()
        )));
    }
    let filter_requirements = QueryDataRequirements::for_filter(selector.as_ref(), count_mode);
    let display_requirements = if from_lockfile {
        QueryDataRequirements::default()
    } else {
        QueryDataRequirements::for_display(count_mode, json_output, verbose, format)
    };
    let include_workspace_root = selector
        .as_ref()
        .is_some_and(|selector| selector.uses_workspace_root());
    let populate_lpm_dependencies =
        filter_requirements.vulnerabilities || display_requirements.vulnerabilities;
    let mut pre_discovery = if from_lockfile {
        PackageInventory::discover_from_lockfile_only(project_dir, include_workspace_root)?
    } else {
        PackageInventory::discover_for_query(
            project_dir,
            include_workspace_root,
            populate_lpm_dependencies,
        )?
    };
    if include_workspace_root {
        pre_discovery.include_workspace_root_graph_with_options(
            from_lockfile,
            !from_lockfile && populate_lpm_dependencies,
        );
    }
    let is_lpm_project =
        pre_discovery.manager == crate::commands::audit::discovery::ManagerKind::Lpm;

    if format == QueryFormat::Mermaid && !is_lpm_project {
        return Err(LpmError::Query(
            "Mermaid output is only supported for LPM-managed projects.".into(),
        ));
    }

    let lpm_root = if is_lpm_project && !from_lockfile {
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
    let mut metadata_state = QueryMetadataState::default();
    let mut external_state = ExternalPackageState::default();
    let mut precomputed_eval: Option<(Vec<usize>, usize)> = None;

    let mut inv: PackageInventory = if from_lockfile {
        let selector_ref = selector
            .as_ref()
            .expect("clap requires a selector unless --count");
        let mut inv = PackageInventory::from_lockfile_only(pre_discovery);
        if !inv.discovery.packages.is_empty() {
            metadata_state = QueryMetadataState::load(
                &mut inv,
                is_lpm_project,
                filter_requirements,
                None,
                true,
            )?;
            let root_dep_names = if needs_dependency_graph && uses_root_anchor && !is_lpm_project {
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
            precomputed_eval = Some(evaluate_selector_matches(
                &inv,
                is_lpm_project,
                selector_ref,
                needs_dependency_graph,
                filter_requirements,
                &disk_state,
                &metadata_state,
                &external_state,
                &root_dep_names,
                &workspace_root_dep_names,
                true,
            ));
        }
        inv
    } else if run_single_lock_local {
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
                metadata_state = QueryMetadataState::load(
                    &mut inv,
                    is_lpm_project,
                    filter_requirements,
                    root,
                    false,
                )?;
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
                    &metadata_state,
                    &external_state,
                    &root_dep_names,
                    &workspace_root_dep_names,
                    false,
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
            if !count_mode {
                metadata_state = QueryMetadataState::load(
                    &mut inv,
                    is_lpm_project,
                    filter_requirements,
                    Some(root),
                    false,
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
        if !count_mode {
            metadata_state = QueryMetadataState::load(
                &mut inv,
                is_lpm_project,
                filter_requirements,
                None,
                false,
            )?;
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
                ..Default::default()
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
            &metadata_state,
            &external_state,
            &root_dep_names,
            &workspace_root_dep_names,
            false,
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
                    if filter_requirements.vulnerabilities || display_requirements.vulnerabilities {
                        obj["is_vulnerable"] = serde_json::json!(external_state.is_vulnerable(
                            index,
                            &pkg.name,
                            &pkg.version
                        ));
                    }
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
    metadata_state: &QueryMetadataState,
    external_state: &ExternalPackageState,
    root_dep_names: &HashSet<String>,
    workspace_root_dep_names: &HashSet<String>,
    from_lockfile: bool,
) -> (Vec<usize>, usize) {
    let lockfile_facts = if filter_requirements.lockfile_fields.any() {
        build_lockfile_facts(
            inv,
            is_lpm_project,
            filter_requirements.lockfile_fields,
            from_lockfile,
        )
    } else {
        Vec::new()
    };
    let manifest_facts = if filter_requirements.manifest_fields.any() {
        disk_state.manifest_fact_refs()
    } else {
        Vec::new()
    };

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
            scope: metadata_state.scope(index),
            lockfile: lockfile_facts.get(index),
            manifest: manifest_facts.get(index).and_then(Option::as_ref),
            is_trusted: metadata_state.is_trusted(index),
            now_unix_secs: metadata_state.now_unix_secs,
        }
    };

    if !needs_dependency_graph {
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();
        let mut matched_indices = Vec::new();
        let mut undecided = 0usize;
        if filter_requirements.lockfile_fields.engine {
            let mut cache = EvalCache::new();
            for index in 0..inv.discovery.packages.len() {
                let pkg = make_context(index);
                match evaluate_with_cache(selector, &pkg, "", &empty_graph, &empty_all, &mut cache)
                {
                    Truth::True => matched_indices.push(index),
                    Truth::Unknown => undecided += 1,
                    Truth::False => {}
                }
            }
        } else {
            for index in 0..inv.discovery.packages.len() {
                let pkg = make_context(index);
                match evaluate_with_key(selector, &pkg, "", &empty_graph, &empty_all) {
                    Truth::True => matched_indices.push(index),
                    Truth::Unknown => undecided += 1,
                    Truth::False => {}
                }
            }
        }
        return (matched_indices, undecided);
    }

    let mut path_counts: HashMap<&str, usize> = HashMap::new();
    let has_duplicate_paths = if !is_lpm_project {
        for pkg in &inv.discovery.packages {
            *path_counts.entry(pkg.path.as_str()).or_insert(0) += 1;
        }
        path_counts.values().any(|&count| count > 1)
    } else {
        false
    };

    let owned_graph_keys: Vec<String> = if is_lpm_project {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.analysis_key())
            .collect()
    } else if has_duplicate_paths {
        inv.discovery
            .packages
            .iter()
            .enumerate()
            .map(|(index, package)| {
                if path_counts.get(package.path.as_str()).copied().unwrap_or(0) > 1 {
                    format!("{}#{index}", package.path)
                } else {
                    package.path.clone()
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let graph_keys: Vec<&str> = if is_lpm_project || has_duplicate_paths {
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
    let snapshot_key_refs: Vec<Option<&str>>;
    let mut dep_graph = if let Some(lf) = lockfile {
        DepGraph::from_lpm_instances(&lf.packages, &graph_keys, &lf.root_resolutions)
    } else {
        dep_graph_entries = inv
            .discovery
            .packages
            .iter()
            .zip(graph_keys.iter().copied())
            .map(|(pkg, key)| DepGraphEntry {
                name: &pkg.name,
                version: &pkg.version,
                path: key,
                dependencies: &pkg.dependencies,
            })
            .collect();
        snapshot_key_refs = inv
            .discovery
            .pnpm_snapshot_keys
            .iter()
            .map(Option::as_deref)
            .collect();
        let mut graph = DepGraph::from_instances_with_snapshot_keys(
            &dep_graph_entries,
            &snapshot_key_refs,
            root_dep_names,
        );
        if !root_dep_names.is_empty() {
            let (definite_roots, uncertain_roots) =
                classify_foreign_root_membership(inv, root_dep_names, &graph_keys);
            graph.set_root_deps(definite_roots);
            graph.set_uncertain_root_deps(uncertain_roots);
        }
        graph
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
        match dep_graph.key_mode {
            query::GraphKeyMode::Name => {
                dep_graph.set_workspace_root_deps(
                    workspace_root_dep_names
                        .iter()
                        .map(|s| s.as_str())
                        .collect(),
                );
            }
            query::GraphKeyMode::Path => {
                let (definite_ws, uncertain_ws) =
                    classify_foreign_root_membership(inv, workspace_root_dep_names, &graph_keys);
                dep_graph.set_workspace_root_deps(definite_ws);
                dep_graph.set_uncertain_workspace_root_deps(uncertain_ws);
            }
            query::GraphKeyMode::Instance => {
                let ws_deps: HashSet<&str> = inv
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
                    .collect();
                dep_graph.set_workspace_root_deps(ws_deps);
            }
        }
    } else if !is_workspace {
        dep_graph.set_workspace_root_deps(dep_graph.root_deps.clone());
        dep_graph.set_uncertain_workspace_root_deps(dep_graph.uncertain_root_deps.clone());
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

/// Scope, trust, and clock metadata loaded lazily for query selectors.
#[derive(Default)]
struct QueryMetadataState {
    scopes: Vec<PackageScopeFacts>,
    trusted: Vec<Option<bool>>,
    now_unix_secs: Option<i64>,
}

impl QueryMetadataState {
    fn load(
        inv: &mut PackageInventory,
        is_lpm_project: bool,
        requirements: QueryDataRequirements,
        lpm_root: Option<&lpm_common::LpmRoot>,
        from_lockfile: bool,
    ) -> Result<Self, LpmError> {
        let scopes = if requirements.scope_fields.any() {
            build_scope_facts(inv, is_lpm_project, requirements.scope_fields)
        } else {
            Vec::new()
        };
        let trusted = if requirements.trust {
            load_trust_state(inv, lpm_root, from_lockfile)?
        } else {
            Vec::new()
        };
        let now_unix_secs = requirements
            .lockfile_fields
            .age
            .then(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
            })
            .flatten();
        Ok(Self {
            scopes,
            trusted,
            now_unix_secs,
        })
    }

    fn scope(&self, index: usize) -> Option<&PackageScopeFacts> {
        self.scopes.get(index)
    }

    fn is_trusted(&self, index: usize) -> Option<bool> {
        self.trusted.get(index).copied().flatten()
    }
}

fn top_level_install_name(path: &str) -> Option<&str> {
    let name = path.strip_prefix("node_modules/")?;
    (!name.contains("node_modules/")).then_some(name)
}

fn foreign_direct_root_status(
    pkg: &crate::commands::audit::discovery::DiscoveredPackage,
    root_names: &HashSet<String>,
    has_hoisted_paths: bool,
    name_counts: &HashMap<&str, usize>,
    path_counts: &HashMap<&str, usize>,
) -> Option<bool> {
    if has_hoisted_paths {
        let Some(install_name) = top_level_install_name(&pkg.path) else {
            return Some(false);
        };
        if !root_names.contains(install_name) {
            return Some(false);
        }
        return if path_counts.get(pkg.path.as_str()).copied().unwrap_or(0) == 1 {
            Some(true)
        } else {
            None
        };
    }
    if !root_names.contains(&pkg.name) {
        return Some(false);
    }
    if name_counts.get(pkg.name.as_str()).copied().unwrap_or(0) == 1 {
        Some(true)
    } else {
        None
    }
}

/// Partition foreign packages into definite vs. uncertain direct dependencies
/// of `root_names`, keeping `:root >` and `:direct` consistent when a foreign
/// lockfile has multiple instances of a root-declared package name.
fn classify_foreign_root_membership<'a>(
    inv: &PackageInventory,
    root_names: &HashSet<String>,
    graph_keys: &[&'a str],
) -> (HashSet<&'a str>, HashSet<&'a str>) {
    use crate::commands::audit::discovery::ManagerKind;

    let has_hoisted_paths = matches!(
        inv.discovery.manager,
        ManagerKind::Npm | ManagerKind::FallbackNodeModules
    ) && !inv.discovery.is_yarn_pnp;

    let mut name_counts: HashMap<&str, usize> = if has_hoisted_paths {
        HashMap::new()
    } else {
        HashMap::with_capacity(inv.discovery.packages.len())
    };
    let mut path_counts: HashMap<&str, usize> = if has_hoisted_paths {
        HashMap::with_capacity(inv.discovery.packages.len())
    } else {
        HashMap::new()
    };
    for pkg in &inv.discovery.packages {
        if has_hoisted_paths {
            *path_counts.entry(pkg.path.as_str()).or_insert(0) += 1;
        } else {
            *name_counts.entry(pkg.name.as_str()).or_insert(0) += 1;
        }
    }

    let mut definite = HashSet::new();
    let mut uncertain = HashSet::new();
    for (pkg, &key) in inv.discovery.packages.iter().zip(graph_keys) {
        match foreign_direct_root_status(
            pkg,
            root_names,
            has_hoisted_paths,
            &name_counts,
            &path_counts,
        ) {
            Some(true) => {
                definite.insert(key);
            }
            Some(false) => {}
            None => {
                uncertain.insert(key);
            }
        }
    }
    (definite, uncertain)
}

fn build_scope_facts(
    inv: &PackageInventory,
    is_lpm_project: bool,
    fields: ScopeFieldRequirements,
) -> Vec<PackageScopeFacts> {
    use crate::commands::audit::discovery::ManagerKind;

    if is_lpm_project && let Some(lockfile) = inv.discovery.retained_lpm_lockfile() {
        let lpm_fields = fields.into_lpm_scope_fields();
        let mut scopes = crate::commands::manifest_metadata::graph::lpm_package_scopes_for(
            lockfile,
            lpm_fields,
            || {
                crate::commands::manifest_metadata::read_json_file(
                    &inv.discovery.project_root.join("package.json"),
                )
                .ok()
            },
        );
        if let Some(workspace) = inv.discovery.workspace_root.as_ref()
            && !workspace.added_keys.is_empty()
        {
            let ws_scopes = crate::commands::manifest_metadata::graph::lpm_package_scopes_for(
                &workspace.lockfile,
                lpm_fields,
                || {
                    crate::commands::manifest_metadata::read_json_file(
                        &workspace.project_root.join("package.json"),
                    )
                    .ok()
                },
            );
            let ws_scope_by_row: HashMap<_, _> = workspace
                .lockfile
                .packages
                .iter()
                .zip(ws_scopes)
                .map(|(lp, scope)| {
                    (
                        (
                            lp.instance_id,
                            lp.name.as_str(),
                            lp.version.as_str(),
                            lp.source.as_deref(),
                        ),
                        scope,
                    )
                })
                .collect();
            for (index, (pkg, lp)) in inv
                .discovery
                .packages
                .iter()
                .zip(&lockfile.packages)
                .enumerate()
            {
                if workspace.added_keys.contains(&pkg.analysis_key())
                    && let Some(&ws_scope) = ws_scope_by_row.get(&(
                        lp.instance_id,
                        lp.name.as_str(),
                        lp.version.as_str(),
                        lp.source.as_deref(),
                    ))
                {
                    scopes[index] = ws_scope;
                }
            }
        }
        return scopes
            .into_iter()
            .map(|scope| PackageScopeFacts {
                is_prod: scope.is_prod,
                is_dev: scope.is_dev,
                is_optional: scope.is_optional,
                is_peer: scope.is_peer,
                is_direct: scope.is_direct,
                is_transitive: scope.is_direct.map(|direct| !direct),
            })
            .collect();
    }

    // Only npm's package-lock.json populates authoritative dev/optional flags
    // during discovery; Yarn omits them and pnpm v9 snapshots omit them.
    let has_authoritative_scope = inv.discovery.manager == ManagerKind::Npm;
    let has_hoisted_paths = matches!(
        inv.discovery.manager,
        ManagerKind::Npm | ManagerKind::FallbackNodeModules
    ) && !inv.discovery.is_yarn_pnp;

    let root_deps = fields
        .direct
        .then(|| read_root_dependencies(&inv.discovery.project_root).ok())
        .flatten();
    let mut name_counts: HashMap<&str, usize> = if root_deps.is_some() && !has_hoisted_paths {
        HashMap::with_capacity(inv.discovery.packages.len())
    } else {
        HashMap::new()
    };
    let mut path_counts: HashMap<&str, usize> = if root_deps.is_some() && has_hoisted_paths {
        HashMap::with_capacity(inv.discovery.packages.len())
    } else {
        HashMap::new()
    };
    if root_deps.is_some() {
        for pkg in &inv.discovery.packages {
            if has_hoisted_paths {
                *path_counts.entry(pkg.path.as_str()).or_insert(0) += 1;
            } else {
                *name_counts.entry(pkg.name.as_str()).or_insert(0) += 1;
            }
        }
    }

    inv.discovery
        .packages
        .iter()
        .map(|pkg| {
            let is_direct = root_deps.as_ref().and_then(|roots| {
                foreign_direct_root_status(
                    pkg,
                    roots,
                    has_hoisted_paths,
                    &name_counts,
                    &path_counts,
                )
            });
            let is_dev_optional =
                has_authoritative_scope && inv.discovery.dev_optional_paths.contains(&pkg.path);
            let (is_prod, is_dev, is_optional) = if has_authoritative_scope {
                if is_dev_optional {
                    (Some(true), Some(true), Some(true))
                } else {
                    (Some(!pkg.is_dev), Some(pkg.is_dev), Some(pkg.is_optional))
                }
            } else {
                (None, None, None)
            };
            PackageScopeFacts {
                is_prod,
                is_dev,
                is_optional,
                is_peer: None,
                is_direct,
                is_transitive: is_direct.map(|direct| !direct),
            }
        })
        .collect()
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn source_identity_from_resolved_url(url: &str) -> Cow<'_, str> {
    if let Ok(parsed) = url::Url::parse(url)
        && matches!(parsed.scheme(), "http" | "https")
    {
        return Cow::Owned(parsed.origin().ascii_serialization());
    }
    Cow::Borrowed(url)
}

fn classify_foreign_source_kind(resolved_url: &str) -> Option<SourceKind> {
    if resolved_url.starts_with("git+")
        || resolved_url.starts_with("git://")
        || resolved_url.starts_with("github:")
    {
        Some(SourceKind::Git)
    } else if resolved_url.starts_with("file:") {
        Some(SourceKind::File)
    } else if resolved_url.starts_with("link:") {
        Some(SourceKind::Link)
    } else if resolved_url.starts_with("workspace:") {
        Some(SourceKind::Workspace)
    } else {
        None
    }
}

enum SeenValue<T> {
    One(T),
    Many,
}

impl<T: PartialEq> SeenValue<T> {
    fn observe(slot: &mut Option<Self>, value: T) {
        match slot {
            None => *slot = Some(Self::One(value)),
            Some(Self::One(existing)) if *existing != value => *slot = Some(Self::Many),
            Some(Self::One(_)) | Some(Self::Many) => {}
        }
    }

    fn is_many(&self) -> bool {
        matches!(self, Self::Many)
    }
}

#[derive(Default)]
struct SourceTracker<T> {
    seen: Option<SeenValue<T>>,
    has_unknown: bool,
}

impl<T: PartialEq> SourceTracker<T> {
    fn observe(&mut self, value: Option<T>) {
        match value {
            Some(v) => SeenValue::observe(&mut self.seen, v),
            None => self.has_unknown = true,
        }
    }

    fn is_multi_source(&self) -> Option<bool> {
        if self.seen.as_ref().is_some_and(SeenValue::is_many) {
            Some(true)
        } else if self.has_unknown {
            None
        } else {
            self.seen.as_ref().map(|_| false)
        }
    }
}

enum ForeignSeenSource<'a> {
    SingleRaw(&'a str),
    SingleOrigin(Cow<'a, str>),
    Many,
}

#[derive(Default)]
struct ForeignSourceTracker<'a> {
    seen: Option<ForeignSeenSource<'a>>,
    has_unknown: bool,
}

impl<'a> ForeignSourceTracker<'a> {
    fn observe(&mut self, value: Option<&'a str>) {
        let Some(raw) = value else {
            self.has_unknown = true;
            return;
        };
        match &mut self.seen {
            None => self.seen = Some(ForeignSeenSource::SingleRaw(raw)),
            Some(ForeignSeenSource::SingleRaw(prev)) => {
                if *prev != raw {
                    let prev_origin = source_identity_from_resolved_url(prev);
                    let next_origin = source_identity_from_resolved_url(raw);
                    if prev_origin == next_origin {
                        self.seen = Some(ForeignSeenSource::SingleOrigin(prev_origin));
                    } else {
                        self.seen = Some(ForeignSeenSource::Many);
                    }
                }
            }
            Some(ForeignSeenSource::SingleOrigin(origin)) => {
                if source_identity_from_resolved_url(raw) != *origin {
                    self.seen = Some(ForeignSeenSource::Many);
                }
            }
            Some(ForeignSeenSource::Many) => {}
        }
    }

    fn is_multi_source(&self) -> Option<bool> {
        if matches!(self.seen, Some(ForeignSeenSource::Many)) {
            Some(true)
        } else if self.has_unknown {
            None
        } else {
            self.seen.as_ref().map(|_| false)
        }
    }
}

struct WorkspaceSourceContext<'a> {
    lockfile_base_dir: &'a Path,
    importers: &'a std::collections::BTreeMap<String, lpm_lockfile::ImporterSnapshot>,
    workspace_importers:
        Option<&'a std::collections::BTreeMap<String, lpm_lockfile::ImporterSnapshot>>,
    workspace_matcher: Option<Option<lpm_workspace::WorkspaceMemberMatcher>>,
    from_lockfile: bool,
}

impl WorkspaceSourceContext<'_> {
    fn classify_lpm_source_kind<'b>(
        &mut self,
        raw: &str,
        row_base_dir: impl FnOnce() -> &'b Path,
        init_matcher: impl FnOnce() -> Option<lpm_workspace::WorkspaceMemberMatcher>,
    ) -> Option<SourceKind> {
        if raw.starts_with("registry+") {
            return Some(SourceKind::Registry);
        }
        if raw.starts_with("git+") {
            return Some(SourceKind::Git);
        }
        if raw.starts_with("tarball+") {
            return Some(SourceKind::Tarball);
        }
        match lpm_lockfile::Source::parse(raw) {
            Ok(lpm_lockfile::Source::Registry { .. }) => Some(SourceKind::Registry),
            Ok(lpm_lockfile::Source::Git { .. }) => Some(SourceKind::Git),
            Ok(lpm_lockfile::Source::Tarball { .. }) => Some(SourceKind::Tarball),
            Ok(lpm_lockfile::Source::Directory { path }) => {
                let is_ws = self.is_workspace_source_path(&path, row_base_dir(), init_matcher);
                Some(if is_ws {
                    SourceKind::Workspace
                } else {
                    SourceKind::File
                })
            }
            Ok(lpm_lockfile::Source::Link { path }) => {
                let is_ws = self.is_workspace_source_path(&path, row_base_dir(), init_matcher);
                Some(if is_ws {
                    SourceKind::Workspace
                } else {
                    SourceKind::Link
                })
            }
            Err(_) => None,
        }
    }

    fn is_workspace_source_path(
        &mut self,
        raw_path: &str,
        row_base_dir: &Path,
        init_matcher: impl FnOnce() -> Option<lpm_workspace::WorkspaceMemberMatcher>,
    ) -> bool {
        let candidate = normalize_lexical_path(&row_base_dir.join(raw_path));
        let normalized_base = normalize_lexical_path(self.lockfile_base_dir);
        let check_importers =
            |map: &std::collections::BTreeMap<String, lpm_lockfile::ImporterSnapshot>| {
                if let Ok(rel) = candidate.strip_prefix(&normalized_base)
                    && let Some(rel_str) = rel.to_str()
                {
                    let key = if rel_str.is_empty() {
                        ".".to_string()
                    } else {
                        rel_str.replace('\\', "/")
                    };
                    if map.contains_key(&key) {
                        return true;
                    }
                }
                false
            };
        if check_importers(self.importers) || self.workspace_importers.is_some_and(check_importers)
        {
            return true;
        }
        let Some(matcher) = self
            .workspace_matcher
            .get_or_insert_with(init_matcher)
            .as_ref()
        else {
            return false;
        };
        if self.from_lockfile {
            matcher.matches_lexical_path(&candidate)
        } else {
            matcher.declares_member(&candidate).unwrap_or(false)
        }
    }
}

fn build_lockfile_facts<'a>(
    inv: &'a PackageInventory,
    is_lpm_project: bool,
    fields: LockfileFieldRequirements,
    from_lockfile: bool,
) -> Vec<PackageLockfileFacts<'a>> {
    use crate::commands::audit::discovery::ManagerKind;

    let packages = &inv.discovery.packages;
    let count = packages.len();
    let lpm_lockfile = is_lpm_project
        .then(|| inv.discovery.retained_lpm_lockfile())
        .flatten();

    let mut versions_by_name: HashMap<&str, Option<SeenValue<&str>>> = if fields.multi_version {
        HashMap::with_capacity(count)
    } else {
        HashMap::new()
    };
    let mut counts_by_nv: HashMap<(&str, &str), usize> = if fields.multi_instance {
        HashMap::with_capacity(count)
    } else {
        HashMap::new()
    };
    let mut lpm_sources_by_name: HashMap<&str, SourceTracker<&str>> =
        if fields.multi_source && lpm_lockfile.is_some() {
            HashMap::with_capacity(count)
        } else {
            HashMap::new()
        };
    let mut foreign_sources_by_name: HashMap<&str, ForeignSourceTracker<'_>> =
        if fields.multi_source && lpm_lockfile.is_none() {
            HashMap::with_capacity(count)
        } else {
            HashMap::new()
        };

    if fields.multi_version || fields.multi_instance || fields.multi_source {
        for (index, pkg) in packages.iter().enumerate() {
            if fields.multi_version {
                SeenValue::observe(
                    versions_by_name.entry(pkg.name.as_str()).or_insert(None),
                    pkg.version.as_str(),
                );
            }
            if fields.multi_instance {
                *counts_by_nv
                    .entry((pkg.name.as_str(), pkg.version.as_str()))
                    .or_insert(0) += 1;
            }
            if fields.multi_source {
                if let Some(lf) = lpm_lockfile {
                    let source_key = lf.packages.get(index).and_then(|lp| lp.source.as_deref());
                    lpm_sources_by_name
                        .entry(pkg.name.as_str())
                        .or_default()
                        .observe(source_key);
                } else {
                    foreign_sources_by_name
                        .entry(pkg.name.as_str())
                        .or_default()
                        .observe(pkg.resolved_url.as_deref());
                }
            }
        }
    }

    if let Some(lf) = lpm_lockfile {
        let lockfile_base_dir = inv
            .discovery
            .lockfile_path
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&inv.discovery.project_root);
        let mut source_ctx = WorkspaceSourceContext {
            lockfile_base_dir,
            importers: &lf.importers,
            workspace_importers: inv
                .discovery
                .workspace_root
                .as_ref()
                .map(|ws| &ws.lockfile.importers),
            workspace_matcher: None,
            from_lockfile,
        };
        let version = lf.metadata.lockfile_version;

        // Build a borrowed (name, version) -> [(source_id, &LockedProvenance)]
        // index once so packages without provenance incur zero hashing or
        // String allocations.
        let provenance_by_nv: HashMap<(&str, &str), Vec<(&str, &lpm_lockfile::LockedProvenance)>> =
            if fields.provenance
                && version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PROVENANCE
                && !lf.provenance.is_empty()
            {
                let mut index: HashMap<(&str, &str), Vec<(&str, &lpm_lockfile::LockedProvenance)>> =
                    HashMap::with_capacity(lf.provenance.len());
                for (key, evidence) in &lf.provenance {
                    if let Some((coord, source_id)) = key.rsplit_once('#')
                        && let Some((name, ver)) = coord.rsplit_once('@')
                    {
                        index
                            .entry((name, ver))
                            .or_default()
                            .push((source_id, evidence));
                    }
                }
                index
            } else {
                HashMap::new()
            };
        let mut source_id_cache: HashMap<Option<&str>, String> = HashMap::new();

        return packages
            .iter()
            .zip(&lf.packages)
            .map(|(pkg, lp)| {
                let source_kind = if fields.source_kind {
                    lp.source.as_deref().and_then(|raw| {
                        source_ctx.classify_lpm_source_kind(
                            raw,
                            || {
                                inv.discovery
                                    .workspace_root
                                    .as_ref()
                                    .filter(|ws| {
                                        !ws.added_keys.is_empty()
                                            && ws.added_keys.contains(&pkg.analysis_key())
                                    })
                                    .map_or(inv.discovery.project_root.as_path(), |ws| {
                                        ws.project_root.as_path()
                                    })
                            },
                            || {
                                let ws_root = inv
                                    .discovery
                                    .workspace_root
                                    .as_ref()
                                    .map(|ws| ws.project_root.clone())
                                    .or_else(|| {
                                        lpm_workspace::find_workspace_root(
                                            &inv.discovery.project_root,
                                        )
                                        .ok()
                                        .flatten()
                                    });
                                ws_root.and_then(|root| {
                                    lpm_workspace::WorkspaceMemberMatcher::from_root(&root)
                                        .ok()
                                        .flatten()
                                })
                            },
                        )
                    })
                } else {
                    None
                };

                let provenance = if fields.provenance {
                    if version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PROVENANCE {
                        let valid = provenance_by_nv
                            .get(&(lp.name.as_str(), lp.version.as_str()))
                            .and_then(|candidates| {
                                let expected_source_id = source_id_cache
                                    .entry(lp.source.as_deref())
                                    .or_insert_with(|| lp.package_key().source_id);
                                candidates
                                    .iter()
                                    .find(|(sid, _)| *sid == expected_source_id.as_str())
                                    .map(|(_, evidence)| *evidence)
                            })
                            .filter(|evidence| {
                                crate::provenance_bundle::validate_locked_provenance_with_digest(
                                    &lp.name,
                                    &lp.version,
                                    lp.integrity.as_deref(),
                                    evidence,
                                )
                                .is_ok()
                            });
                        Some(match valid {
                            Some(evidence) => PackageProvenanceFact {
                                present: true,
                                publisher: evidence.snapshot.publisher.as_deref(),
                            },
                            None => PackageProvenanceFact {
                                present: false,
                                publisher: None,
                            },
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                let is_signed = (fields.signed && version >= 4).then(|| {
                    lp.integrity.as_deref().is_some_and(|i| !i.is_empty())
                        && lp.registry_signatures.iter().any(|sig| {
                            sig.keyid.as_deref().is_some_and(|k| !k.is_empty())
                                && sig.sig.as_deref().is_some_and(|s| !s.is_empty())
                        })
                });
                let platform = (fields.platform && version >= 3).then(|| PackagePlatformFacts {
                    os: &lp.os,
                    cpu: &lp.cpu,
                    libc: &lp.libc,
                    libc_uncertain: lf.libc_may_be_missing(lp),
                });
                let node_engine = (fields.engine
                    && version >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES)
                    .then_some(lp.node_engine.as_deref());
                let is_multi_source = if fields.multi_source {
                    lpm_sources_by_name
                        .get(pkg.name.as_str())
                        .and_then(SourceTracker::is_multi_source)
                } else {
                    None
                };

                PackageLockfileFacts {
                    source_kind,
                    is_patched: fields.patched.then_some(pkg.patch_sha256.is_some()),
                    provenance,
                    is_signed,
                    has_integrity: fields.integrity.then(|| {
                        lp.integrity
                            .as_deref()
                            .is_some_and(|integrity| !integrity.is_empty())
                    }),
                    published_at_secs: fields
                        .age
                        .then(|| {
                            lp.registry_published_at
                                .as_deref()
                                .and_then(query::parse_rfc3339_unix_secs)
                        })
                        .flatten(),
                    unpacked_size: fields
                        .size
                        .then(|| lp.unpacked_size.map(std::num::NonZeroU64::get))
                        .flatten(),
                    platform,
                    node_engine,
                    is_multi_version: fields.multi_version.then(|| {
                        versions_by_name
                            .get(pkg.name.as_str())
                            .and_then(Option::as_ref)
                            .is_some_and(SeenValue::is_many)
                    }),
                    is_multi_instance: fields.multi_instance.then(|| {
                        counts_by_nv
                            .get(&(pkg.name.as_str(), pkg.version.as_str()))
                            .is_some_and(|&n| n > 1)
                    }),
                    is_multi_source,
                }
            })
            .collect();
    }

    let is_fallback = inv.discovery.manager == ManagerKind::FallbackNodeModules;
    packages
        .iter()
        .map(|pkg| {
            let source_kind = fields
                .source_kind
                .then(|| {
                    pkg.resolved_url
                        .as_deref()
                        .and_then(classify_foreign_source_kind)
                })
                .flatten();
            let is_multi_source = if fields.multi_source {
                foreign_sources_by_name
                    .get(pkg.name.as_str())
                    .and_then(ForeignSourceTracker::is_multi_source)
            } else {
                None
            };
            PackageLockfileFacts {
                source_kind,
                is_patched: None,
                provenance: None,
                is_signed: None,
                has_integrity: (fields.integrity && !is_fallback).then(|| {
                    pkg.integrity
                        .as_deref()
                        .is_some_and(|integrity| !integrity.is_empty())
                }),
                published_at_secs: None,
                unpacked_size: None,
                platform: None,
                node_engine: None,
                is_multi_version: fields.multi_version.then(|| {
                    versions_by_name
                        .get(pkg.name.as_str())
                        .and_then(Option::as_ref)
                        .is_some_and(SeenValue::is_many)
                }),
                is_multi_instance: fields.multi_instance.then(|| {
                    counts_by_nv
                        .get(&(pkg.name.as_str(), pkg.version.as_str()))
                        .is_some_and(|&n| n > 1)
                }),
                is_multi_source,
            }
        })
        .collect()
}

fn read_project_trusted_dependencies(
    project_dir: &Path,
) -> Result<Option<lpm_workspace::TrustedDependencies>, LpmError> {
    let path = project_dir.join("package.json");
    let (content, _) = match lpm_common::read_text_regular_file_capped_with_metadata(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(read) => read,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(lpm_common::BoundedReadError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            LpmError::PackageJson(format!(
                "cannot read trustedDependencies from {}: {error}",
                path.display()
            ))
        })?;
    let raw = manifest
        .get("lpm")
        .and_then(|lpm| lpm.get("trustedDependencies"));
    let Some(raw) = raw else {
        return Ok(None);
    };
    let parsed: lpm_workspace::TrustedDependencies =
        serde_json::from_value(raw.clone()).map_err(|error| {
            LpmError::PackageJson(format!(
                "package.json trustedDependencies has invalid shape: {error}"
            ))
        })?;
    Ok(Some(parsed))
}

fn load_trust_state(
    inv: &mut PackageInventory,
    lpm_root: Option<&lpm_common::LpmRoot>,
    from_lockfile: bool,
) -> Result<Vec<Option<bool>>, LpmError> {
    let count = inv.discovery.packages.len();
    // Honor the active project's own explicit `lpm.trustedDependencies` (even
    // if empty) first, falling back to the workspace root's policy only when
    // the member declares none.
    let trusted = match read_project_trusted_dependencies(&inv.discovery.project_root)? {
        Some(project_trusted) => Some(project_trusted),
        None => {
            let workspace_root_dir = inv
                .discovery
                .workspace_root
                .as_ref()
                .map(|ws| ws.project_root.clone())
                .or_else(|| {
                    lpm_workspace::find_workspace_root(&inv.discovery.project_root)
                        .ok()
                        .flatten()
                })
                .filter(|ws_root| ws_root != &inv.discovery.project_root);
            match workspace_root_dir.as_deref() {
                Some(ws_root) => read_project_trusted_dependencies(ws_root)?,
                None => None,
            }
        }
    };
    let Some(trusted) = trusted else {
        return Ok(vec![Some(false); count]);
    };

    match trusted {
        lpm_workspace::TrustedDependencies::Legacy(names) => {
            let name_set: HashSet<&str> = names.iter().map(String::as_str).collect();
            Ok(inv
                .discovery
                .packages
                .iter()
                .map(|pkg| Some(name_set.contains(pkg.name.as_str())))
                .collect())
        }
        lpm_workspace::TrustedDependencies::Rich(map) => {
            let mut candidates_by_coord: HashMap<
                (&str, &str),
                Vec<&lpm_workspace::TrustedDependencyBinding>,
            > = HashMap::new();
            for (key, binding) in &map {
                let coord = key.split_once('#').map_or(key.as_str(), |(c, _)| c);
                if let Some((name, version)) = coord.rsplit_once('@') {
                    candidates_by_coord
                        .entry((name, version))
                        .or_default()
                        .push(binding);
                }
            }

            let truth_to_opt = |truth: Truth| match truth {
                Truth::True => Some(true),
                Truth::False => Some(false),
                Truth::Unknown => None,
            };
            let integrity_truth = |binding: &lpm_workspace::TrustedDependencyBinding,
                                   actual: Option<&str>| match (
                binding.integrity.as_deref(),
                actual,
            ) {
                (Some(stored), Some(actual)) => {
                    if stored == actual {
                        Truth::True
                    } else {
                        Truth::False
                    }
                }
                (Some(_), None) => Truth::Unknown,
                (None, _) => Truth::True,
            };

            let mut needs_script_hash = Vec::new();
            let mut results: Vec<Option<bool>> = vec![Some(false); count];

            for (index, pkg) in inv.discovery.packages.iter().enumerate() {
                let Some(bindings) =
                    candidates_by_coord.get(&(pkg.name.as_str(), pkg.version.as_str()))
                else {
                    continue;
                };
                let mut combined = Truth::False;
                let mut has_script_candidate = false;
                for &binding in bindings {
                    let i_truth = integrity_truth(binding, pkg.integrity.as_deref());
                    if i_truth == Truth::False {
                        continue;
                    }
                    if binding.script_hash.is_none() {
                        combined = combined.max(i_truth);
                    } else if from_lockfile {
                        combined = combined.max(i_truth.min(Truth::Unknown));
                    } else {
                        has_script_candidate = true;
                    }
                }
                if combined == Truth::True || !has_script_candidate {
                    results[index] = truth_to_opt(combined);
                } else {
                    needs_script_hash.push(index);
                }
            }

            if !needs_script_hash.is_empty() {
                let project_root = crate::commands::audit::inventory::open_project_root(
                    &inv.discovery.project_root,
                )
                .ok();
                for index in needs_script_hash {
                    let pkg = &inv.discovery.packages[index];
                    let script_hash_outcome: Result<Option<String>, ()> =
                        crate::commands::audit::inventory::open_verified_package_source_path(
                            project_root.as_ref(),
                            &inv.discovery.project_root,
                            pkg,
                            lpm_root,
                            inv.baseline_index.as_ref(),
                        )
                        .ok()
                        .and_then(|(verified_dir_handle, verified_path)| {
                            lpm_security::script_hash::try_compute_script_hash_with_phase_bodies_in_dir(
                                &verified_dir_handle,
                                &verified_path,
                            )
                            .ok()
                        })
                        .map(|opt| opt.map(|computed| computed.hash))
                        .ok_or(());

                    let bindings = &candidates_by_coord[&(pkg.name.as_str(), pkg.version.as_str())];
                    let mut combined = Truth::False;
                    for &binding in bindings {
                        let i_truth = integrity_truth(binding, pkg.integrity.as_deref());
                        if i_truth == Truth::False {
                            continue;
                        }
                        let s_truth = match binding.script_hash.as_deref() {
                            None => Truth::True,
                            Some(stored) => match &script_hash_outcome {
                                Err(()) => Truth::Unknown,
                                Ok(Some(actual)) => {
                                    if stored == actual.as_str() {
                                        Truth::True
                                    } else {
                                        Truth::False
                                    }
                                }
                                // Matches `lpm_workspace::trust::binding_matches_query`:
                                // a clean package with no lifecycle scripts does not
                                // violate a recorded script_hash constraint.
                                Ok(None) => Truth::True,
                            },
                        };
                        combined = combined.max(i_truth.min(s_truth));
                        if combined == Truth::True {
                            break;
                        }
                    }
                    results[index] = truth_to_opt(combined);
                }
            }

            Ok(results)
        }
    }
}

/// Owned manifest metadata read from a package's `package.json`.
#[derive(Clone, Debug, Default)]
struct OwnedManifestFact {
    license_expression: Option<String>,
    licenses: Vec<String>,
    is_private: Option<bool>,
    script_phases: Option<Vec<String>>,
}

/// What a query read from each package's files, indexed like the
/// inventory's packages; empty when the query didn't ask for that fact.
#[derive(Default)]
struct PackageDiskState {
    has_scripts: Vec<Option<bool>>,
    is_built: Vec<Option<bool>>,
    skill_names: Vec<Vec<String>>,
    manifests: Vec<Option<OwnedManifestFact>>,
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

    fn manifest_fact_refs(&self) -> Vec<Option<PackageManifestFacts<'_>>> {
        self.manifests
            .iter()
            .map(|entry| {
                entry.as_ref().map(|m| PackageManifestFacts {
                    license_expression: m.license_expression.as_deref(),
                    licenses: m.licenses.as_slice(),
                    is_private: m.is_private,
                    script_phases: m.script_phases.as_deref(),
                })
            })
            .collect()
    }
}

/// The facts one package's files gave.
struct PackageDiskFacts {
    has_scripts: Option<bool>,
    is_built: Option<bool>,
    skill_names: Vec<String>,
    manifest: Option<OwnedManifestFact>,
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
    if requirements.manifest_fields.any() {
        state.manifests.resize(count, None);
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
        let (has_scripts, manifest) = if requirements.scripts || requirements.manifest_fields.any()
        {
            read_package_manifest_facts(
                &directory,
                requirements.scripts,
                requirements.manifest_fields,
            )
            .map_err(|error| {
                LpmError::Query(format!(
                    "cannot read package.json for {}@{}: {}",
                    package.name,
                    package.version,
                    query_error_detail(&error)
                ))
            })?
        } else {
            (None, None)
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
            manifest,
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
        if requirements.manifest_fields.any() {
            state.manifests[index] = facts.manifest;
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

struct QueryPackageManifest {
    scripts: Option<serde_json::Value>,
    gypfile: Option<serde_json::Value>,
    license: Option<serde_json::Value>,
    licenses: Option<serde_json::Value>,
    private: Option<serde_json::Value>,
}

struct QueryPackageManifestSeed {
    want_scripts: bool,
    want_gypfile: bool,
    want_license: bool,
    want_private: bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for QueryPackageManifestSeed {
    type Value = QueryPackageManifest;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor {
            want_scripts: bool,
            want_gypfile: bool,
            want_license: bool,
            want_private: bool,
        }
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = QueryPackageManifest;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut scripts = None;
                let mut gypfile = None;
                let mut license = None;
                let mut licenses = None;
                let mut private = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "scripts" if self.want_scripts => scripts = Some(map.next_value()?),
                        "gypfile" if self.want_gypfile => gypfile = Some(map.next_value()?),
                        "license" if self.want_license => license = Some(map.next_value()?),
                        "licenses" if self.want_license => licenses = Some(map.next_value()?),
                        "private" if self.want_private => private = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(QueryPackageManifest {
                    scripts,
                    gypfile,
                    license,
                    licenses,
                    private,
                })
            }
        }
        deserializer.deserialize_map(Visitor {
            want_scripts: self.want_scripts,
            want_gypfile: self.want_gypfile,
            want_license: self.want_license,
            want_private: self.want_private,
        })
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

fn read_package_manifest_facts(
    package_dir: &cap_std::fs::Dir,
    need_scripts_flag: bool,
    manifest_fields: ManifestFieldRequirements,
) -> Result<(Option<bool>, Option<OwnedManifestFact>), LpmError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
    use serde::de::DeserializeSeed as _;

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
    let want_scripts = need_scripts_flag || manifest_fields.script_phases;
    let want_gypfile = need_scripts_flag || manifest_fields.script_phases_includes_install;
    let seed = QueryPackageManifestSeed {
        want_scripts,
        want_gypfile,
        want_license: manifest_fields.license,
        want_private: manifest_fields.private,
    };
    let mut deserializer =
        serde_json::Deserializer::from_str(lpm_common::strip_utf8_bom_str(&content));
    let parsed = seed
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value))
        .map_err(|error| LpmError::Query(format!("invalid package.json: {error}")))?;

    let scripts = parsed
        .scripts
        .as_ref()
        .and_then(serde_json::Value::as_object);
    // Align with script_hash: any non-empty string body (including whitespace)
    // or non-null non-string value counts as declaring a script.
    let phase_declared = |value: &serde_json::Value| match value {
        serde_json::Value::String(body) => !body.is_empty(),
        serde_json::Value::Null => false,
        _ => true,
    };
    let names_lifecycle = need_scripts_flag
        && scripts.is_some_and(|map| {
            LIFECYCLE_SCRIPTS
                .iter()
                .any(|phase| map.get(*phase).is_some_and(phase_declared))
        });
    let has_explicit_install = scripts
        .and_then(|map| map.get("install"))
        .is_some_and(phase_declared);

    let need_gyp_probe = (need_scripts_flag && !names_lifecycle)
        || (manifest_fields.script_phases_includes_install && !has_explicit_install);
    let implicit_gyp_install = if need_gyp_probe {
        let install = scripts
            .and_then(|s| s.get("install"))
            .and_then(serde_json::Value::as_str);
        let preinstall = scripts
            .and_then(|s| s.get("preinstall"))
            .and_then(serde_json::Value::as_str);
        let gypfile = parsed.gypfile.as_ref().and_then(serde_json::Value::as_bool);
        lpm_security::native_build::scripts_leave_install_to_binding_gyp(
            install, preinstall, gypfile,
        ) && has_regular_file(package_dir, lpm_security::native_build::BINDING_GYP)?
    } else {
        false
    };

    let has_scripts = need_scripts_flag.then_some(names_lifecycle || implicit_gyp_install);

    let manifest = if manifest_fields.any() {
        let (license_expression, licenses) = if manifest_fields.license {
            let mut license_obj = serde_json::Map::new();
            if let Some(license) = parsed.license {
                license_obj.insert("license".into(), license);
            }
            if let Some(licenses) = parsed.licenses {
                license_obj.insert("licenses".into(), licenses);
            }
            let meta = crate::commands::manifest_metadata::extract_manifest_metadata(
                &serde_json::Value::Object(license_obj),
            );
            let expr = if meta.licenses.is_empty() {
                String::new()
            } else {
                crate::commands::manifest_metadata::license_expression_from_list(&meta.licenses)
            };
            (Some(expr), meta.licenses)
        } else {
            (None, Vec::new())
        };
        let is_private = if manifest_fields.private {
            match parsed.private.as_ref() {
                Some(serde_json::Value::Bool(flag)) => Some(*flag),
                Some(serde_json::Value::String(s)) if s == "true" => Some(true),
                Some(serde_json::Value::String(s)) if s == "false" => Some(false),
                None => Some(false),
                Some(_) => None,
            }
        } else {
            None
        };
        let script_phases = if manifest_fields.script_phases {
            let mut phases: Vec<String> = scripts
                .into_iter()
                .flat_map(|map| map.iter())
                .filter(|(_, body)| phase_declared(body))
                .map(|(phase, _)| phase.clone())
                .collect();
            if implicit_gyp_install && !phases.iter().any(|phase| phase == "install") {
                phases.push("install".into());
            }
            Some(phases)
        } else {
            None
        };
        Some(OwnedManifestFact {
            license_expression,
            licenses,
            is_private,
            script_phases,
        })
    } else {
        None
    };

    Ok((has_scripts, manifest))
}

fn check_has_lifecycle_scripts(package_dir: &cap_std::fs::Dir) -> Result<bool, LpmError> {
    Ok(
        read_package_manifest_facts(package_dir, true, ManifestFieldRequirements::default())?
            .0
            .unwrap_or(false),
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
        let metadata_state = QueryMetadataState::default();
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
            &metadata_state,
            &external_state,
            &empty,
            &empty,
            false,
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
            &metadata_state,
            &external_state,
            &empty,
            &empty,
            false,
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

    #[test]
    fn from_lockfile_capability_gate_accepts_metadata_and_rejects_disk_or_network_selectors() {
        for allowed in [
            ":prod:direct",
            ":dev:transitive",
            r#"[name^="@scope/"]:semver("^1.0.0")"#,
            ":type(registry, git):patched:signed:integrity",
            r#":provenance("github:org/*"):age(<7d):size(>1KB)"#,
            r#":platform(linux):engine(node, "20"):multi-version:trusted"#,
        ] {
            let parsed = parse_selector(allowed).unwrap();
            assert!(
                parsed
                    .first_unsupported_capability(FROM_LOCKFILE_CAPABILITIES)
                    .is_none(),
                "`{allowed}` should be allowed under --from-lockfile"
            );
        }
        for rejected in [
            ":eval",
            ":scripts",
            ":built",
            ":vulnerable",
            ":deprecated",
            ":skills",
            r#"[license="MIT"]"#,
            "[private=true]",
            ":script(postinstall)",
            r#":domain("*.example.com")"#,
            ":test-only(eval)",
        ] {
            let parsed = parse_selector(rejected).unwrap();
            assert!(
                parsed
                    .first_unsupported_capability(FROM_LOCKFILE_CAPABILITIES)
                    .is_some(),
                "`{rejected}` must be rejected under --from-lockfile"
            );
        }
    }

    #[test]
    fn build_lockfile_facts_rejects_tampered_provenance_integrity_binding() {
        use lpm_lockfile::{LockedPackage, LockedProvenance, Lockfile, LockfileMetadata};

        let valid_integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let expected_sha512_hex = hex::encode(
            base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            )
            .unwrap(),
        );

        let good_pkg = LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                "good-pkg",
                "1.0.0",
                "registry+https://registry.npmjs.org",
                "root/good-pkg",
            )),
            name: "good-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some(valid_integrity.into()),
            ..Default::default()
        };
        let tampered_pkg = LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                "tampered-pkg",
                "1.0.0",
                "registry+https://registry.npmjs.org",
                "root/tampered-pkg",
            )),
            name: "tampered-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some(valid_integrity.into()),
            ..Default::default()
        };

        let mut lockfile = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![good_pkg.clone(), tampered_pkg.clone()],
            ..Default::default()
        };
        for pkg in [&good_pkg, &tampered_pkg] {
            lockfile.root_resolutions.insert(
                pkg.name.clone(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: pkg.instance_id,
                    package: pkg.name.clone(),
                    version: pkg.version.clone(),
                    source: pkg.source.clone(),
                },
            );
        }
        let good_snapshot = lpm_common::ProvenanceSnapshot {
            present: true,
            publisher: Some("github:acme/good".into()),
            ..Default::default()
        };
        let good_subject = lpm_common::npm_package_purl("good-pkg", "1.0.0");
        let good_digest = crate::provenance_bundle::verified_provenance_digest(
            &good_snapshot,
            &good_subject,
            &expected_sha512_hex,
            1_700_000_000,
            "log",
            1,
        );
        lockfile.provenance.insert(
            good_pkg.package_key().lockfile_id(),
            LockedProvenance {
                snapshot: good_snapshot,
                subject_name: good_subject,
                subject_sha512: expected_sha512_hex.clone(),
                integrated_time_secs: 1_700_000_000,
                log_id: "log".into(),
                log_index: 1,
                bundle_sha256: good_digest,
            },
        );
        // Tampered publisher with stale digest (even with matching integrity!).
        let tampered_original_snapshot = lpm_common::ProvenanceSnapshot {
            present: true,
            publisher: Some("github:untrusted/evil".into()),
            ..Default::default()
        };
        let tampered_subject = lpm_common::npm_package_purl("tampered-pkg", "1.0.0");
        let stale_digest = crate::provenance_bundle::verified_provenance_digest(
            &tampered_original_snapshot,
            &tampered_subject,
            &expected_sha512_hex,
            1_700_000_000,
            "log",
            2,
        );
        lockfile.provenance.insert(
            tampered_pkg.package_key().lockfile_id(),
            LockedProvenance {
                snapshot: lpm_common::ProvenanceSnapshot {
                    present: true,
                    publisher: Some("github:acme/spoofed".into()),
                    ..Default::default()
                },
                subject_name: tampered_subject,
                subject_sha512: expected_sha512_hex,
                integrated_time_secs: 1_700_000_000,
                log_id: "log".into(),
                log_index: 2,
                bundle_sha256: stale_digest,
            },
        );

        let mut discovery = crate::commands::audit::discovery::DiscoveryResult::nothing_installed(
            PathBuf::from("/tmp/project"),
        );
        discovery.packages = vec![
            crate::commands::audit::discovery::DiscoveredPackage {
                name: "good-pkg".into(),
                version: "1.0.0".into(),
                instance_id: good_pkg.instance_id,
                path: "node_modules/good-pkg".into(),
                integrity: Some(valid_integrity.into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: crate::commands::audit::discovery::ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            },
            crate::commands::audit::discovery::DiscoveredPackage {
                name: "tampered-pkg".into(),
                version: "1.0.0".into(),
                instance_id: tampered_pkg.instance_id,
                path: "node_modules/tampered-pkg".into(),
                integrity: Some(valid_integrity.into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: crate::commands::audit::discovery::ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            },
        ];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(lockfile));
        let inv = PackageInventory::from_lockfile_only(discovery);
        let facts = build_lockfile_facts(
            &inv,
            true,
            LockfileFieldRequirements {
                provenance: true,
                ..Default::default()
            },
            true,
        );
        assert_eq!(facts[0].provenance.map(|p| p.present), Some(true));
        assert_eq!(
            facts[0].provenance.and_then(|p| p.publisher),
            Some("github:acme/good")
        );
        assert_eq!(facts[1].provenance.map(|p| p.present), Some(false));
    }

    #[test]
    fn duplicate_foreign_parent_paths_distinguish_parent_versions_for_child_combinator() {
        use crate::commands::audit::discovery::{DiscoveredPackage, DiscoveryResult, ScanMode};

        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/project"));
        discovery.is_yarn_pnp = true;
        discovery.packages = vec![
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
                dependencies: vec![("bar".into(), "1.0.0".into())],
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
            DiscoveredPackage {
                name: "bar".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/bar".into(),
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
        let inv = PackageInventory::from_lockfile_only(discovery);
        let disk_state = PackageDiskState::default();
        let metadata_state = QueryMetadataState::default();
        let external_state = ExternalPackageState::default();
        let root_deps: HashSet<String> = ["foo".into()].into_iter().collect();
        let empty = HashSet::new();

        let sel_v1_bar = parse_selector("#foo@1.0.0 > #bar").unwrap();
        let (matched, undecided) = evaluate_selector_matches(
            &inv,
            false,
            &sel_v1_bar,
            true,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        );
        assert_eq!(matched, vec![2]);
        assert_eq!(undecided, 0);

        let sel_v2_bar = parse_selector("#foo@2.0.0 > #bar").unwrap();
        let (matched, undecided) = evaluate_selector_matches(
            &inv,
            false,
            &sel_v2_bar,
            true,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        );
        assert!(matched.is_empty());
        assert_eq!(undecided, 0);

        let sel_root_foo = parse_selector(":root > #foo").unwrap();
        let (matched, undecided) = evaluate_selector_matches(
            &inv,
            false,
            &sel_root_foo,
            true,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        );
        // Multiple Yarn PnP instances of root-declared `foo` are ambiguous, so
        // `:root > #foo` must stay undecided rather than matching both versions.
        assert!(matched.is_empty());
        assert_eq!(undecided, 2);
    }

    #[test]
    fn foreign_yarn_and_pnpm_scope_facts_stay_unknown_while_npm_is_definite() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","dependencies":{"debug":"^4.0.0"}}"#,
        )
        .unwrap();

        let make_pkg =
            |version: &str, path: &str, is_dev: bool, is_optional: bool| DiscoveredPackage {
                name: "debug".into(),
                version: version.into(),
                instance_id: None,
                path: path.into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::OsvOnly,
                is_dev,
                is_optional,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            };

        let all_scope = ScopeFieldRequirements {
            prod_dev: true,
            optional: true,
            peer: true,
            direct: true,
        };
        for manager in [ManagerKind::Yarn, ManagerKind::Pnpm] {
            let mut discovery = DiscoveryResult::nothing_installed(dir.path().to_path_buf());
            discovery.manager = manager;
            discovery.packages = vec![
                make_pkg("4.0.0", "node_modules/debug", false, false),
                make_pkg("2.0.0", "node_modules/debug", false, false),
            ];
            let inv = PackageInventory::from_lockfile_only(discovery);
            let scopes = build_scope_facts(&inv, false, all_scope);
            for scope in &scopes {
                assert_eq!(
                    scope.is_prod, None,
                    "manager {manager:?} must leave :prod unknown"
                );
                assert_eq!(
                    scope.is_dev, None,
                    "manager {manager:?} must leave :dev unknown"
                );
                assert_eq!(
                    scope.is_optional, None,
                    "manager {manager:?} must leave :optional unknown"
                );
                assert_eq!(
                    scope.is_direct, None,
                    "manager {manager:?} with duplicate instances must leave :direct unknown"
                );
            }
        }

        let mut npm_discovery = DiscoveryResult::nothing_installed(dir.path().to_path_buf());
        npm_discovery.manager = ManagerKind::Npm;
        npm_discovery.packages = vec![
            make_pkg("4.0.0", "node_modules/debug", false, false),
            make_pkg("2.0.0", "node_modules/a/node_modules/debug", true, true),
        ];
        let npm_inv = PackageInventory::from_lockfile_only(npm_discovery);
        let npm_scopes = build_scope_facts(&npm_inv, false, all_scope);
        assert_eq!(npm_scopes[0].is_prod, Some(true));
        assert_eq!(npm_scopes[0].is_dev, Some(false));
        assert_eq!(npm_scopes[0].is_direct, Some(true));
        assert_eq!(npm_scopes[1].is_prod, Some(false));
        assert_eq!(npm_scopes[1].is_dev, Some(true));
        assert_eq!(npm_scopes[1].is_optional, Some(true));
        assert_eq!(npm_scopes[1].is_direct, Some(false));
    }

    #[test]
    fn multi_source_returns_unknown_when_sibling_lacks_source_and_true_when_two_known_exist() {
        use crate::commands::audit::discovery::{DiscoveredPackage, DiscoveryResult, ScanMode};

        let make_pkg = |version: &str, resolved: Option<&str>| DiscoveredPackage {
            name: "foo".into(),
            version: version.into(),
            instance_id: None,
            path: format!("node_modules/foo-{version}"),
            integrity: None,
            patch_sha256: None,
            resolved_url: resolved.map(str::to_owned),
            local_source_dir: None,
            scan_mode: ScanMode::OsvOnly,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: vec![],
        };

        let fields = LockfileFieldRequirements {
            multi_source: true,
            ..Default::default()
        };

        let mut one_known_one_missing = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/p"));
        one_known_one_missing.packages = vec![
            make_pkg("1.0.0", Some("git+https://github.com/org/foo.git")),
            make_pkg("2.0.0", None),
        ];
        let inv = PackageInventory::from_lockfile_only(one_known_one_missing);
        let facts = build_lockfile_facts(&inv, false, fields, true);
        assert_eq!(facts[0].is_multi_source, None);
        assert_eq!(facts[1].is_multi_source, None);

        let mut two_known_one_missing = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/p"));
        two_known_one_missing.packages = vec![
            make_pkg("1.0.0", Some("git+https://github.com/org/foo.git")),
            make_pkg(
                "2.0.0",
                Some("https://registry.npmjs.org/foo/-/foo-2.0.0.tgz"),
            ),
            make_pkg("3.0.0", None),
        ];
        let inv = PackageInventory::from_lockfile_only(two_known_one_missing);
        let facts = build_lockfile_facts(&inv, false, fields, true);
        assert_eq!(facts[0].is_multi_source, Some(true));
        assert_eq!(facts[1].is_multi_source, Some(true));
        assert_eq!(facts[2].is_multi_source, Some(true));
    }

    #[test]
    fn pre_v3_and_pre_v14_lockfiles_leave_negative_optional_peer_and_libc_unknown() {
        use lpm_lockfile::{LockedPackage, Lockfile, LockfileMetadata};

        let pkg = LockedPackage {
            name: "native-linux".into(),
            version: "1.0.0".into(),
            os: vec!["linux".into()],
            ..Default::default()
        };
        let lockfile_v1 = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: 1,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![pkg.clone()],
            ..Default::default()
        };
        let scopes =
            crate::commands::manifest_metadata::graph::lpm_package_scopes(&lockfile_v1, || None);
        assert_eq!(scopes[0].is_optional, None);
        assert_eq!(scopes[0].is_peer, None);

        let lockfile_v13 = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: 13,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![pkg],
            ..Default::default()
        };
        let mut discovery = crate::commands::audit::discovery::DiscoveryResult::nothing_installed(
            PathBuf::from("/tmp/p"),
        );
        discovery.packages = vec![crate::commands::audit::discovery::DiscoveredPackage {
            name: "native-linux".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/native-linux".into(),
            integrity: None,
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: crate::commands::audit::discovery::ScanMode::RegistryAndStore,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: vec![],
        }];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(lockfile_v13));
        let inv = PackageInventory::from_lockfile_only(discovery);
        let facts = build_lockfile_facts(
            &inv,
            true,
            LockfileFieldRequirements {
                platform: true,
                ..Default::default()
            },
            true,
        );
        assert!(facts[0].platform.unwrap().libc_uncertain);
    }

    #[test]
    fn trusted_ignores_top_level_list_and_stays_unknown_on_or_combine_malformed_or_symlink() {
        use crate::commands::audit::discovery::{DiscoveredPackage, DiscoveryResult, ScanMode};

        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("node_modules/alpha");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0","scripts":{"postinstall":"echo hi"}}"#,
        )
        .unwrap();

        let make_inv = |integrity: Option<&str>| {
            let mut discovery = DiscoveryResult::nothing_installed(dir.path().to_path_buf());
            discovery.packages = vec![DiscoveredPackage {
                name: "alpha".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/alpha".into(),
                integrity: integrity.map(str::to_owned),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![],
            }];
            PackageInventory::from_lockfile_only(discovery)
        };

        // 1. Top-level Bun-style trustedDependencies is ignored.
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","trustedDependencies":["alpha"]}"#,
        )
        .unwrap();
        let mut inv = make_inv(None);
        assert_eq!(
            load_trust_state(&mut inv, None, false).unwrap(),
            vec![Some(false)]
        );

        // 2. Rich OR combine: binding A has unverifiable integrity (Unknown),
        //    binding B has mismatched scriptHash (False) -> Unknown || False == Unknown.
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "app",
  "lpm": {
    "trustedDependencies": {
      "alpha@1.0.0#a": { "integrity": "sha512-missing" },
      "alpha@1.0.0#b": { "scriptHash": "sha256-deadbeef" }
    }
  }
}"#,
        )
        .unwrap();
        let mut inv = make_inv(None);
        assert_eq!(load_trust_state(&mut inv, None, false).unwrap(), vec![None]);

        // 3. Malformed installed package.json -> Unknown (not False).
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "app",
  "lpm": {
    "trustedDependencies": {
      "alpha@1.0.0": { "scriptHash": "sha256-deadbeef" }
    }
  }
}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("package.json"), "{ invalid json").unwrap();
        let mut inv = make_inv(None);
        assert_eq!(load_trust_state(&mut inv, None, false).unwrap(), vec![None]);

        // 4. Symlinked package.json inside a real package directory -> Unknown (not followed).
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(
                outside.path().join("package.json"),
                r#"{"name":"alpha","version":"1.0.0","scripts":{"postinstall":"echo hi"}}"#,
            )
            .unwrap();
            let hash = lpm_security::script_hash::compute_script_hash(outside.path()).unwrap();
            std::fs::write(
                dir.path().join("package.json"),
                format!(
                    r#"{{"name":"app","lpm":{{"trustedDependencies":{{"alpha@1.0.0":{{"scriptHash":"{hash}"}}}}}}}}"#
                ),
            )
            .unwrap();
            std::fs::remove_file(pkg_dir.join("package.json")).unwrap();
            std::os::unix::fs::symlink(
                outside.path().join("package.json"),
                pkg_dir.join("package.json"),
            )
            .unwrap();
            let mut inv = make_inv(None);
            assert_eq!(load_trust_state(&mut inv, None, false).unwrap(), vec![None]);

            // 5. Symlinked package directory escaping project root -> Unknown (not followed).
            std::fs::remove_dir_all(&pkg_dir).unwrap();
            std::os::unix::fs::symlink(outside.path(), &pkg_dir).unwrap();
            let mut inv = make_inv(None);
            assert_eq!(load_trust_state(&mut inv, None, false).unwrap(), vec![None]);
        }

        // 6. Missing project package.json returns Some(false) without error.
        let empty_dir = tempfile::tempdir().unwrap();
        assert!(
            read_project_trusted_dependencies(empty_dir.path())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn workspace_root_graph_uses_workspace_root_scopes_for_added_packages() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ScanMode, WorkspaceRootDiscovery,
        };
        use lpm_lockfile::{
            ImporterSnapshot, LockedPackage, LockedRootResolution, Lockfile, LockfileMetadata,
        };

        let member_pkg = LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                "member-prod",
                "1.0.0",
                "registry+https://registry.npmjs.org",
                "root/member-prod",
            )),
            name: "member-prod".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        };
        let ws_dev_pkg = LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                "ws-dev-tool",
                "1.0.0",
                "registry+https://registry.npmjs.org",
                "root/ws-dev-tool",
            )),
            name: "ws-dev-tool".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        };

        let mut member_lf = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![member_pkg.clone()],
            ..Default::default()
        };
        member_lf.root_resolutions.insert(
            "member-prod".into(),
            LockedRootResolution {
                instance_id: member_pkg.instance_id,
                package: "member-prod".into(),
                version: "1.0.0".into(),
                source: member_pkg.source.clone(),
            },
        );
        let mut member_imp = ImporterSnapshot::default();
        member_imp
            .dependencies
            .insert("member-prod".into(), "1.0.0".into());
        member_lf.importers.insert(".".into(), member_imp);

        let mut ws_lf = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![ws_dev_pkg.clone()],
            ..Default::default()
        };
        ws_lf.root_resolutions.insert(
            "ws-dev-tool".into(),
            LockedRootResolution {
                instance_id: ws_dev_pkg.instance_id,
                package: "ws-dev-tool".into(),
                version: "1.0.0".into(),
                source: ws_dev_pkg.source,
            },
        );
        let mut ws_imp = ImporterSnapshot::default();
        ws_imp
            .dev_dependencies
            .insert("ws-dev-tool".into(), "1.0.0".into());
        ws_lf.importers.insert(".".into(), ws_imp);

        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/ws/packages/a"));
        discovery.packages = vec![DiscoveredPackage {
            name: "member-prod".into(),
            version: "1.0.0".into(),
            instance_id: member_pkg.instance_id,
            path: "node_modules/member-prod".into(),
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
        }];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(member_lf));
        discovery.workspace_root = Some(WorkspaceRootDiscovery {
            project_root: PathBuf::from("/tmp/ws"),
            lockfile: std::sync::Arc::new(ws_lf),
            added_keys: HashSet::new(),
        });
        discovery.include_workspace_root_graph_with_options(true, false);

        let inv = PackageInventory::from_lockfile_only(discovery);
        let scopes = build_scope_facts(
            &inv,
            true,
            ScopeFieldRequirements {
                prod_dev: true,
                optional: true,
                peer: true,
                direct: true,
            },
        );
        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].is_prod, Some(true));
        assert_eq!(scopes[0].is_dev, Some(false));
        assert_eq!(scopes[1].is_prod, Some(false));
        assert_eq!(scopes[1].is_dev, Some(true));
        assert_eq!(scopes[1].is_direct, Some(true));
    }

    #[test]
    fn manifest_facts_align_empty_script_bodies_and_parse_string_or_invalid_private_field() {
        let dir = tempfile::tempdir().unwrap();
        let all_fields = ManifestFieldRequirements {
            license: false,
            private: true,
            script_phases: true,
            script_phases_includes_install: false,
        };

        // Empty string postinstall -> has_scripts = false, script_phases = [].
        // String "private": "true" -> is_private = Some(true).
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","private":"true","scripts":{"postinstall":""}}"#,
        )
        .unwrap();
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let (has_scripts, manifest) =
            read_package_manifest_facts(&cap_dir, true, all_fields).unwrap();
        assert_eq!(has_scripts, Some(false));
        let manifest = manifest.unwrap();
        assert_eq!(manifest.is_private, Some(true));
        assert!(manifest.script_phases.unwrap().is_empty());

        // Whitespace-only or non-string lifecycle script counts as declaring a script.
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","scripts":{"postinstall":"   "}}"#,
        )
        .unwrap();
        let (has_scripts, manifest) =
            read_package_manifest_facts(&cap_dir, true, all_fields).unwrap();
        assert_eq!(has_scripts, Some(true));
        assert_eq!(
            manifest.unwrap().script_phases.unwrap(),
            vec!["postinstall"]
        );

        // Non-boolean/non-string "private": 123 -> is_private = None (Unknown).
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","private":123}"#,
        )
        .unwrap();
        let (_, manifest) = read_package_manifest_facts(&cap_dir, false, all_fields).unwrap();
        assert_eq!(manifest.unwrap().is_private, None);
    }

    #[test]
    fn workspace_member_projection_resolves_local_workspace_source_relative_to_member() {
        use crate::commands::audit::discovery::{DiscoveredPackage, DiscoveryResult, ScanMode};
        use lpm_lockfile::{LockedPackage, Lockfile, LockfileMetadata};

        let ws = tempfile::tempdir().unwrap();
        let docs_dir = ws.path().join("docs");
        let lib_dir = ws.path().join("packages/workspace-lib");
        std::fs::create_dir_all(&docs_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["docs","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            docs_dir.join("package.json"),
            r#"{"name":"docs","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"workspace-lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let lockfile = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
            },
            packages: vec![LockedPackage {
                name: "workspace-lib".into(),
                version: "1.0.0".into(),
                source: Some("directory+../packages/workspace-lib".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut discovery = DiscoveryResult::nothing_installed(docs_dir);
        discovery.lockfile_path = Some(ws.path().join("lpm.lock"));
        discovery.packages = vec![DiscoveredPackage {
            name: "workspace-lib".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/workspace-lib".into(),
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
        }];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(lockfile));

        let inv = PackageInventory::from_lockfile_only(discovery);
        let facts = build_lockfile_facts(
            &inv,
            true,
            LockfileFieldRequirements {
                source_kind: true,
                ..Default::default()
            },
            true,
        );
        assert_eq!(facts[0].source_kind, Some(SourceKind::Workspace));
    }

    #[test]
    fn trusted_inherits_workspace_root_policy_and_matches_scriptless_packages_with_matching_integrity()
     {
        use crate::commands::audit::discovery::{DiscoveredPackage, DiscoveryResult, ScanMode};

        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/app");
        let pkg_dir = member.join("node_modules/scriptless");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{
  "name": "ws",
  "private": true,
  "workspaces": ["packages/*"],
  "lpm": {
    "trustedDependencies": {
      "scriptless@1.0.0": { "integrity": "sha512-ok", "scriptHash": "sha256-stale" }
    }
  }
}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"scriptless","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut discovery = DiscoveryResult::nothing_installed(member);
        discovery.packages = vec![DiscoveredPackage {
            name: "scriptless".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/scriptless".into(),
            integrity: Some("sha512-ok".into()),
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: ScanMode::RegistryAndStore,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: vec![],
        }];
        let mut inv = PackageInventory::from_lockfile_only(discovery);
        assert_eq!(
            load_trust_state(&mut inv, None, false).unwrap(),
            vec![Some(true)]
        );

        // Explicit empty member `lpm.trustedDependencies: []` overrides workspace root trust.
        std::fs::write(
            ws.path().join("packages/app/package.json"),
            r#"{"name":"app","version":"1.0.0","lpm":{"trustedDependencies":[]}}"#,
        )
        .unwrap();
        assert_eq!(
            load_trust_state(&mut inv, None, false).unwrap(),
            vec![Some(false)]
        );

        // In-package symlinked delegate script matches approval hash via cap_std::fs::Dir.
        #[cfg(unix)]
        {
            std::fs::create_dir_all(pkg_dir.join("lib")).unwrap();
            std::fs::write(pkg_dir.join("lib/install.js"), "console.log('ok');\n").unwrap();
            std::os::unix::fs::symlink("lib/install.js", pkg_dir.join("install.js")).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                r#"{"name":"scriptless","version":"1.0.0","scripts":{"install":"node install.js"}}"#,
            )
            .unwrap();
            let hash = lpm_security::script_hash::compute_script_hash(&pkg_dir).unwrap();
            std::fs::write(
                ws.path().join("packages/app/package.json"),
                format!(
                    r#"{{"name":"app","version":"1.0.0","lpm":{{"trustedDependencies":{{"scriptless@1.0.0":{{"scriptHash":"{hash}"}}}}}}}}"#
                ),
            )
            .unwrap();
            assert_eq!(
                load_trust_state(&mut inv, None, false).unwrap(),
                vec![Some(true)]
            );
        }
    }

    #[test]
    fn npm_lockfile_without_resolved_and_with_dev_optional_preserves_rows_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"npm-app","dependencies":{"no-resolved":"1.0.0"},"devDependencies":{"dual-opt":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{
  "name": "npm-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "npm-app", "version": "1.0.0" },
    "node_modules/no-resolved": {
      "version": "1.0.0",
      "integrity": "sha512-abc"
    },
    "node_modules/dual-opt": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/dual-opt/-/dual-opt-1.0.0.tgz",
      "integrity": "sha512-def",
      "devOptional": true
    }
  }
}"#,
        )
        .unwrap();

        let lockfile_only_discovery =
            PackageInventory::discover_from_lockfile_only(dir.path(), false).unwrap();
        let normal_discovery =
            PackageInventory::discover_for_query(dir.path(), false, false).unwrap();
        assert_eq!(lockfile_only_discovery.packages.len(), 2);
        assert_eq!(normal_discovery.packages.len(), 2);
        let inv = PackageInventory::from_lockfile_only(lockfile_only_discovery);
        let scopes = build_scope_facts(
            &inv,
            false,
            ScopeFieldRequirements {
                prod_dev: true,
                optional: true,
                peer: true,
                direct: true,
            },
        );
        let dual_idx = inv
            .discovery
            .packages
            .iter()
            .position(|p| p.name == "dual-opt")
            .unwrap();
        let no_res_idx = inv
            .discovery
            .packages
            .iter()
            .position(|p| p.name == "no-resolved")
            .unwrap();
        assert_eq!(scopes[no_res_idx].is_prod, Some(true));
        assert_eq!(scopes[no_res_idx].is_optional, Some(false));
        assert_eq!(scopes[dual_idx].is_prod, Some(true));
        assert_eq!(scopes[dual_idx].is_dev, Some(true));
        assert_eq!(scopes[dual_idx].is_optional, Some(true));
    }
}
