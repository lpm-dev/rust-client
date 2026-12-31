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
    self, DepGraph, DepGraphEntry, EvalCache, ExpectConstraint, PackageContext, PackageDiffFacts,
    PackageInventoryFacts, PackageLockfileFacts, PackageManifestFacts, PackagePlatformFacts,
    PackageProvenanceFact, PackageScopeFacts, PseudoClass, QueryCapabilities, RootPathTree,
    Selector, Severity, SourceKind, Truth, UnsupportedSelector, count_all_tags,
    evaluate_with_cache, evaluate_with_key, explain_with_cache, parse_selector,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Lifecycle script phases to check for `has_scripts`.
const LIFECYCLE_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];

/// Build state marker filename (must match build.rs).
const BUILD_MARKER: &str = ".lpm-built";

/// Maximum lockfile size read from disk or `git show` for `--against`.
const MAX_BASELINE_LOCKFILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum per-tag file paths rendered by `--explain`.
const EXPLAIN_TAG_FILES_LIMIT: usize = 5;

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
    .union(QueryCapabilities::TRUST)
    .union(QueryCapabilities::DIFF)
    .union(QueryCapabilities::INVENTORY);

const FROM_LOCKFILE_CAPABILITIES: QueryCapabilities = QueryCapabilities::IDENTITY
    .union(QueryCapabilities::ATTRIBUTES)
    .union(QueryCapabilities::SCOPE)
    .union(QueryCapabilities::LOCKFILE_METADATA)
    .union(QueryCapabilities::TRUST)
    .union(QueryCapabilities::DIFF)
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
    overridden: bool,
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
                PseudoClass::Overridden => self.overridden = true,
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
            Selector::Not(inner) | Selector::Has(inner) | Selector::DependsOn(inner) => {
                self.collect(inner);
            }
            Selector::DirectChild { parent, child }
            | Selector::Descendant {
                ancestor: parent,
                descendant: child,
            } => {
                self.collect(parent);
                self.collect(child);
            }
            Selector::Id(_)
            | Selector::Attr(_)
            | Selector::Semver(_)
            | Selector::Script(_)
            | Selector::Domain(_)
            | Selector::TestOnly(_)
            | Selector::Skill(_)
            | Selector::Changed(_) => {}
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
            || self.overridden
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
            overridden: self.overridden && !already.overridden,
        }
    }

    fn merge(&mut self, other: Self) {
        self.source_kind |= other.source_kind;
        self.patched |= other.patched;
        self.provenance |= other.provenance;
        self.signed |= other.signed;
        self.integrity |= other.integrity;
        self.age |= other.age;
        self.size |= other.size;
        self.platform |= other.platform;
        self.engine |= other.engine;
        self.multi_version |= other.multi_version;
        self.multi_instance |= other.multi_instance;
        self.multi_source |= other.multi_source;
        self.overridden |= other.overridden;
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
            Selector::Not(inner) | Selector::Has(inner) | Selector::DependsOn(inner) => {
                self.collect(inner);
            }
            Selector::DirectChild { parent, child }
            | Selector::Descendant {
                ancestor: parent,
                descendant: child,
            } => {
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

    fn merge(&mut self, other: Self) {
        self.prod_dev |= other.prod_dev;
        self.optional |= other.optional;
        self.peer |= other.peer;
        self.direct |= other.direct;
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
            Selector::Not(inner) | Selector::Has(inner) | Selector::DependsOn(inner) => {
                self.collect(inner);
            }
            Selector::DirectChild { parent, child }
            | Selector::Descendant {
                ancestor: parent,
                descendant: child,
            } => {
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

    fn merge(&mut self, other: Self) {
        self.license |= other.license;
        self.private |= other.private;
        self.script_phases |= other.script_phases;
        self.script_phases_includes_install |= other.script_phases_includes_install;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DiffFieldRequirements {
    added: bool,
    any_changed: bool,
    version: bool,
    integrity: bool,
    provenance: bool,
    source: bool,
    patch: bool,
    dependencies: bool,
}

impl DiffFieldRequirements {
    fn from_selector(selector: &Selector) -> Self {
        let mut req = Self::default();
        req.collect(selector);
        req
    }

    fn collect(&mut self, selector: &Selector) {
        use lpm_security::query::DiffField;
        match selector {
            Selector::PseudoClass(PseudoClass::Added) => self.added = true,
            Selector::PseudoClass(PseudoClass::Changed) => self.any_changed = true,
            Selector::Changed(fields) => {
                for &field in fields {
                    match field {
                        DiffField::Version => self.version = true,
                        DiffField::Integrity => self.integrity = true,
                        DiffField::Provenance => self.provenance = true,
                        DiffField::Source => self.source = true,
                        DiffField::Patch => self.patch = true,
                        DiffField::Dependencies => self.dependencies = true,
                    }
                }
            }
            Selector::And(parts) | Selector::Or(parts) | Selector::Is(parts) => {
                for part in parts {
                    self.collect(part);
                }
            }
            Selector::Not(inner) | Selector::Has(inner) | Selector::DependsOn(inner) => {
                self.collect(inner);
            }
            Selector::DirectChild { parent, child }
            | Selector::Descendant {
                ancestor: parent,
                descendant: child,
            } => {
                self.collect(parent);
                self.collect(child);
            }
            _ => {}
        }
    }

    fn any(self) -> bool {
        self.added
            || self.any_changed
            || self.version
            || self.integrity
            || self.provenance
            || self.source
            || self.patch
            || self.dependencies
    }

    fn needs_change_fields(self) -> bool {
        self.any_changed
            || self.version
            || self.integrity
            || self.provenance
            || self.source
            || self.patch
            || self.dependencies
    }

    fn without(self, already: Self) -> Self {
        Self {
            added: self.added && !already.added,
            any_changed: self.any_changed && !already.any_changed,
            version: self.version && !already.version,
            integrity: self.integrity && !already.integrity,
            provenance: self.provenance && !already.provenance,
            source: self.source && !already.source,
            patch: self.patch && !already.patch,
            dependencies: self.dependencies && !already.dependencies,
        }
    }

    fn merge(&mut self, other: Self) {
        self.added |= other.added;
        self.any_changed |= other.any_changed;
        self.version |= other.version;
        self.integrity |= other.integrity;
        self.provenance |= other.provenance;
        self.source |= other.source;
        self.patch |= other.patch;
        self.dependencies |= other.dependencies;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct InventoryFieldRequirements {
    missing: bool,
    platform_skipped: bool,
}

impl InventoryFieldRequirements {
    fn from_selector(selector: &Selector) -> Self {
        let mut req = Self::default();
        req.collect(selector);
        req
    }

    fn collect(&mut self, selector: &Selector) {
        match selector {
            Selector::PseudoClass(PseudoClass::Missing) => self.missing = true,
            Selector::PseudoClass(PseudoClass::PlatformSkipped) => self.platform_skipped = true,
            Selector::And(parts) | Selector::Or(parts) | Selector::Is(parts) => {
                for part in parts {
                    self.collect(part);
                }
            }
            Selector::Not(inner) | Selector::Has(inner) | Selector::DependsOn(inner) => {
                self.collect(inner);
            }
            Selector::DirectChild { parent, child }
            | Selector::Descendant {
                ancestor: parent,
                descendant: child,
            } => {
                self.collect(parent);
                self.collect(child);
            }
            _ => {}
        }
    }

    fn any(self) -> bool {
        self.missing || self.platform_skipped
    }

    fn without(self, already: Self) -> Self {
        Self {
            missing: self.missing && !already.missing,
            platform_skipped: self.platform_skipped && !already.platform_skipped,
        }
    }

    fn merge(&mut self, other: Self) {
        self.missing |= other.missing;
        self.platform_skipped |= other.platform_skipped;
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
    diff_fields: DiffFieldRequirements,
    inventory_fields: InventoryFieldRequirements,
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
                diff_fields: DiffFieldRequirements::default(),
                inventory_fields: InventoryFieldRequirements::default(),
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
            diff_fields: if caps.contains(QueryCapabilities::DIFF) {
                DiffFieldRequirements::from_selector(selector)
            } else {
                DiffFieldRequirements::default()
            },
            inventory_fields: if caps.contains(QueryCapabilities::INVENTORY) {
                InventoryFieldRequirements::from_selector(selector)
            } else {
                InventoryFieldRequirements::default()
            },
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
            diff_fields: DiffFieldRequirements::default(),
            inventory_fields: InventoryFieldRequirements::default(),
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
            diff_fields: self.diff_fields.without(already.diff_fields),
            inventory_fields: self.inventory_fields.without(already.inventory_fields),
        }
    }

    fn needs_disk_state(self) -> bool {
        self.scripts || self.built || self.skills || self.manifest_fields.any()
    }

    fn merge(&mut self, other: Self) {
        self.analysis |= other.analysis;
        self.scripts |= other.scripts;
        self.built |= other.built;
        self.vulnerabilities |= other.vulnerabilities;
        self.deprecations |= other.deprecations;
        self.skills |= other.skills;
        self.scope_fields.merge(other.scope_fields);
        self.lockfile_fields.merge(other.lockfile_fields);
        self.manifest_fields.merge(other.manifest_fields);
        self.trust |= other.trust;
        self.diff_fields.merge(other.diff_fields);
        self.inventory_fields.merge(other.inventory_fields);
    }
}

/// Identity of a package matched by a `QuerySelector`, used when `--query`
/// filters another LPM command's package set.
#[derive(Debug, Clone)]
pub(crate) struct MatchedPackageIdentity {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) path: String,
    pub(crate) local_source_dir: Option<PathBuf>,
    pub(crate) source: Option<String>,
    pub(crate) integrity: Option<String>,
    pub(crate) instance_id: Option<lpm_common::PackageInstanceId>,
}

/// Evaluation result of a reusable `--query` selector for cross-command
/// filtering (`graph`, `licenses`, `sbom`, `audit`, `rebuild`, `approve-scripts`).
#[derive(Debug, Clone)]
pub(crate) struct QueryMatchSet {
    pub(crate) selector: String,
    pub(crate) matched: Vec<MatchedPackageIdentity>,
    pub(crate) undecided_count: usize,
    instance_to_index: HashMap<lpm_common::PackageInstanceId, usize>,
    indices_by_name: HashMap<String, Vec<usize>>,
    /// `(name, version, integrity)` keys that appear more than once across the
    /// project's discovered inventory. Used by `approve-scripts --query` to
    /// force script-hash verification even when only one colliding instance is
    /// still blocked.
    ambiguous_artifact_keys: HashSet<(String, String, Option<String>)>,
}

impl QueryMatchSet {
    #[cfg(test)]
    pub(crate) fn from_inventory_for_test(
        selector: String,
        inv: &PackageInventory,
        matched_indices: &[usize],
        undecided_count: usize,
    ) -> Self {
        Self::from_inventory(selector, inv, matched_indices, undecided_count)
    }

    fn from_inventory(
        selector: String,
        inv: &PackageInventory,
        matched_indices: &[usize],
        undecided_count: usize,
    ) -> Self {
        let mut matched = Vec::with_capacity(matched_indices.len());
        let mut instance_to_index = HashMap::with_capacity(matched_indices.len());
        let mut indices_by_name: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(matched_indices.len());
        let lockfile_packages = inv
            .discovery
            .retained_lpm_lockfile()
            .map(|lf| lf.packages.as_slice());

        for &idx in matched_indices {
            let pkg = &inv.discovery.packages[idx];
            let source = lockfile_packages
                .and_then(|rows| rows.get(idx))
                .and_then(|row| row.source.clone());
            let matched_pos = matched.len();
            if let Some(id) = pkg.instance_id {
                instance_to_index.insert(id, matched_pos);
            }
            if let Some(bucket) = indices_by_name.get_mut(&pkg.name) {
                bucket.push(matched_pos);
            } else {
                indices_by_name.insert(pkg.name.clone(), vec![matched_pos]);
            }
            matched.push(MatchedPackageIdentity {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                path: pkg.path.clone(),
                local_source_dir: pkg.local_source_dir.clone(),
                source,
                integrity: pkg.integrity.clone(),
                instance_id: pkg.instance_id,
            });
        }

        let mut ambiguous_artifact_keys = HashSet::new();
        if !indices_by_name.is_empty() {
            let mut seen_keys: HashSet<(&str, &str, Option<&str>)> =
                HashSet::with_capacity(matched.len());
            for pkg in &inv.discovery.packages {
                if !indices_by_name.contains_key(&pkg.name) {
                    continue;
                }
                let key = (
                    pkg.name.as_str(),
                    pkg.version.as_str(),
                    pkg.integrity.as_deref(),
                );
                if !seen_keys.insert(key) {
                    ambiguous_artifact_keys.insert((
                        pkg.name.clone(),
                        pkg.version.clone(),
                        pkg.integrity.clone(),
                    ));
                }
            }
        }

        Self {
            selector,
            matched,
            undecided_count,
            instance_to_index,
            indices_by_name,
            ambiguous_artifact_keys,
        }
    }

    /// Fail closed if any package could not be decided by the selector.
    pub(crate) fn require_decided(&self) -> Result<(), LpmError> {
        if self.undecided_count > 0 {
            return Err(LpmError::Query(format!(
                "selector `{}` left {} package(s) undecided; run `lpm query --explain \"{}\"` to inspect missing data",
                self.selector, self.undecided_count, self.selector
            )));
        }
        Ok(())
    }

    /// Match a package node using exact instance identity when present, or
    /// exact `(name, version, source, integrity)` for legacy lockfile entries.
    pub(crate) fn matches_node_identity(
        &self,
        name: &str,
        version: &str,
        instance_id: Option<lpm_common::PackageInstanceId>,
        source: Option<&str>,
        integrity: Option<&str>,
    ) -> bool {
        if self.matched.is_empty() {
            return false;
        }
        let sources_match = |matched_source: Option<&str>, candidate_source: Option<&str>| {
            if matched_source == candidate_source {
                return true;
            }
            match (matched_source, candidate_source) {
                (Some(a), Some(b)) => {
                    lpm_lockfile::normalize_source_for_importer(".", a)
                        == lpm_lockfile::normalize_source_for_importer(".", b)
                }
                _ => false,
            }
        };
        if let Some(id) = instance_id {
            return self.instance_to_index.get(&id).is_some_and(|&idx| {
                let m = &self.matched[idx];
                m.name == name
                    && m.version == version
                    && sources_match(m.source.as_deref(), source)
                    && m.integrity.as_deref() == integrity
            });
        }
        self.indices_by_name.get(name).is_some_and(|indices| {
            indices.iter().any(|&idx| {
                let m = &self.matched[idx];
                m.instance_id.is_none()
                    && m.version == version
                    && sources_match(m.source.as_deref(), source)
                    && m.integrity.as_deref() == integrity
            })
        })
    }

    pub(crate) fn matches_locked_package(&self, lp: &lpm_lockfile::LockedPackage) -> bool {
        self.matches_locked_package_with_instance_id(lp, lp.instance_id)
    }

    pub(crate) fn matches_locked_package_with_instance_id(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
    ) -> bool {
        self.matches_locked_package_for_importer(lp, instance_id, ".")
    }

    pub(crate) fn matches_locked_package_for_importer(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
        importer: &str,
    ) -> bool {
        let normalized_source = lp
            .source
            .as_deref()
            .map(|src| lpm_lockfile::normalize_source_for_importer(importer, src));
        self.matches_node_identity(
            &lp.name,
            &lp.version,
            instance_id,
            normalized_source.as_deref(),
            lp.integrity.as_deref(),
        )
    }
}

impl crate::commands::rebuild::RebuildQueryMatcher for QueryMatchSet {
    fn selector(&self) -> &str {
        &self.selector
    }

    fn is_empty(&self) -> bool {
        self.matched.is_empty()
    }

    fn matches_locked_package(&self, lp: &lpm_lockfile::LockedPackage) -> bool {
        QueryMatchSet::matches_locked_package(self, lp)
    }

    fn matches_locked_package_with_instance_id(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
    ) -> bool {
        QueryMatchSet::matches_locked_package_with_instance_id(self, lp, instance_id)
    }

    fn matches_locked_package_for_importer(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
        importer: &str,
    ) -> bool {
        QueryMatchSet::matches_locked_package_for_importer(self, lp, instance_id, importer)
    }
}

impl QueryMatchSet {
    pub(crate) fn matches_discovered_package_with_source(
        &self,
        pkg: &crate::commands::audit::discovery::DiscoveredPackage,
        source: Option<&str>,
    ) -> bool {
        if self.matched.is_empty() {
            return false;
        }
        if let Some(id) = pkg.instance_id {
            return self.instance_to_index.get(&id).is_some_and(|&idx| {
                let m = &self.matched[idx];
                m.name == pkg.name
                    && m.version == pkg.version
                    && m.integrity == pkg.integrity
                    && (source.is_none() || m.source.as_deref() == source)
            });
        }
        self.indices_by_name.get(&pkg.name).is_some_and(|indices| {
            indices.iter().any(|&idx| {
                let m = &self.matched[idx];
                m.instance_id.is_none()
                    && m.version == pkg.version
                    && m.path == pkg.path
                    && m.integrity == pkg.integrity
                    && m.source.as_deref() == source
            })
        })
    }

    pub(crate) fn matches_blocked_package(&self, bp: &crate::build_state::BlockedPackage) -> bool {
        if self.matched.is_empty() {
            return false;
        }
        self.indices_by_name.get(&bp.name).is_some_and(|indices| {
            indices.iter().any(|&idx| {
                let m = &self.matched[idx];
                m.version == bp.version && m.integrity == bp.integrity
            })
        })
    }

    /// True when more than one discovered package in the project shares
    /// `(bp.name, bp.version, bp.integrity)`.
    pub(crate) fn is_artifact_identity_ambiguous(
        &self,
        bp: &crate::build_state::BlockedPackage,
    ) -> bool {
        self.ambiguous_artifact_keys.contains(&(
            bp.name.clone(),
            bp.version.clone(),
            bp.integrity.clone(),
        ))
    }

    /// Return all matched package identities whose `(name, version, integrity)`
    /// exactly matches `bp`, used to disambiguate colliding blocked entries by
    /// script hash.
    pub(crate) fn matched_entries_for_blocked(
        &self,
        bp: &crate::build_state::BlockedPackage,
    ) -> Vec<&MatchedPackageIdentity> {
        let Some(indices) = self.indices_by_name.get(&bp.name) else {
            return Vec::new();
        };
        indices
            .iter()
            .filter_map(|&idx| {
                let m = &self.matched[idx];
                (m.version == bp.version && m.integrity == bp.integrity).then_some(m)
            })
            .collect()
    }
}

/// Options controlling cross-command `--query` evaluation.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct QueryEvalOptions {
    /// Keep lockfile rows omitted from `node_modules` (e.g., dev deps omitted by
    /// `--prod`), matching lockfile-based commands (`graph`, `licenses`, `sbom`, `audit`).
    pub(crate) keep_omitted_rows: bool,
    /// Populate `@lpm.dev/*` direct npm dependencies during discovery so `audit`
    /// can reuse the returned inventory for OSV lookups without re-discovering.
    pub(crate) populate_lpm_dependencies: bool,
    /// Merge workspace member lockfile projections when running at a workspace root.
    pub(crate) include_workspace_members: bool,
}

/// Full result of evaluating a cross-command `--query` selector, retaining the
/// underlying inventory and exact matched indices for downstream reuse (`audit`).
pub(crate) struct ProjectQueryEvaluation {
    pub(crate) match_set: QueryMatchSet,
    pub(crate) inventory: PackageInventory,
    pub(crate) matched_indices: Vec<usize>,
    pub(crate) analysis_loaded: bool,
}

/// Evaluate a parsed `QuerySelector` against `project_dir` and return its
/// matched package set for cross-command reuse (`--query`).
pub(crate) async fn evaluate_project_query(
    client: &RegistryClient,
    project_dir: &Path,
    selector: &QuerySelector,
) -> Result<QueryMatchSet, LpmError> {
    let evaluation = evaluate_project_query_with_inventory(
        client,
        project_dir,
        selector,
        QueryEvalOptions {
            include_workspace_members: true,
            ..QueryEvalOptions::default()
        },
    )
    .await?;
    Ok(evaluation.match_set)
}

/// Evaluate a parsed `QuerySelector` with explicit options and return the
/// resulting `QueryMatchSet`, the underlying `PackageInventory`, exact matched
/// indices, and whether behavioral analyses were loaded into `inventory.analyses`.
pub(crate) async fn evaluate_project_query_with_inventory(
    client: &RegistryClient,
    project_dir: &Path,
    selector: &QuerySelector,
    options: QueryEvalOptions,
) -> Result<ProjectQueryEvaluation, LpmError> {
    let requirements = QueryDataRequirements::for_filter(Some(&selector.parsed), false);
    if requirements.diff_fields.any() {
        return Err(LpmError::Query(
            "`:added` and `:changed` selectors require `lpm query --against <lockfile|git-ref>`."
                .into(),
        ));
    }
    let bucket_key = CheckBucketKey {
        from_lockfile: false,
        keep_inventory_absent: options.keep_omitted_rows || requirements.inventory_fields.any(),
        include_workspace_root: selector.parsed.uses_workspace_root(),
        include_workspace_members: options.include_workspace_members,
    };
    let mut baseline_cache = SharedBaselineCache::default();
    let (inv, mut evals) = evaluate_selector_bucket(
        client,
        project_dir,
        bucket_key,
        &[(&selector.parsed, requirements)],
        None,
        &mut baseline_cache,
        options.populate_lpm_dependencies,
        true,
    )
    .await?;
    let eval = evals
        .pop()
        .expect("single selector produces one evaluation");
    let match_set = QueryMatchSet::from_inventory(
        selector.raw.clone(),
        &inv,
        &eval.matched_indices,
        eval.undecided_count,
    );
    Ok(ProjectQueryEvaluation {
        match_set,
        inventory: inv,
        matched_indices: eval.matched_indices,
        analysis_loaded: requirements.analysis,
    })
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct CheckBucketKey {
    from_lockfile: bool,
    keep_inventory_absent: bool,
    include_workspace_root: bool,
    include_workspace_members: bool,
}

/// Caches the raw baseline input (avoiding duplicate `git show` / file reads)
/// while keeping parsed projections strictly isolated between member-only and
/// workspace-root buckets.
#[derive(Default)]
struct SharedBaselineCache {
    raw_input: Option<BaselineLockfileInput>,
    parsed_by_workspace_root: [Option<ParsedBaselineLockfile>; 2],
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_selector_bucket(
    client: &RegistryClient,
    project_dir: &Path,
    bucket: CheckBucketKey,
    selectors: &[(&Selector, QueryDataRequirements)],
    against: Option<&str>,
    baseline_cache: &mut SharedBaselineCache,
    extra_populate_lpm_dependencies: bool,
    json_output: bool,
) -> Result<(PackageInventory, Vec<QueryEvaluation>), LpmError> {
    let store_version = lpm_store::StoreVersion::from_env();
    let mut combined = QueryDataRequirements::default();
    let mut needs_dependency_graph = false;
    let mut selector_uses_root = false;
    let mut any_uses_workspace_root = false;
    for &(selector, reqs) in selectors {
        combined.merge(reqs);
        if selector.needs_dependency_graph() {
            needs_dependency_graph = true;
        }
        let caps = selector.capabilities();
        if caps.contains(QueryCapabilities::ROOT)
            || caps.contains(QueryCapabilities::WORKSPACE_ROOT)
        {
            selector_uses_root = true;
        }
        if selector.uses_workspace_root() {
            any_uses_workspace_root = true;
        }
    }

    let populate_lpm_dependencies = combined.vulnerabilities || extra_populate_lpm_dependencies;
    let needs_network = combined.vulnerabilities
        || combined.deprecations
        || (!bucket.from_lockfile && combined.lockfile_fields.age);

    // Offload synchronous discovery, store locking, virtual-store indexing,
    // behavioral analysis, and local metadata loading onto Tokio's blocking
    // thread pool while preserving the active workspace discovery cache scope.
    let project_dir_owned = project_dir.to_path_buf();
    let against_owned = against.map(str::to_owned);
    let captured_ws = crate::workspace_discovery_cache::capture_scope();
    let mut taken_baseline_cache = std::mem::take(baseline_cache);

    let (inv, is_lpm_project, disk_state, metadata_state, returned_baseline_cache) =
        tokio::task::spawn_blocking(move || {
            crate::workspace_discovery_cache::run_in_captured_scope(captured_ws, move || {
                let reachability = if bucket.from_lockfile {
                    crate::commands::audit::discovery::Reachability::Skip
                } else if combined.inventory_fields.missing {
                    crate::commands::audit::discovery::Reachability::Track
                } else if combined.inventory_fields.platform_skipped {
                    crate::commands::audit::discovery::Reachability::TrackPlatformSkipped
                } else {
                    crate::commands::audit::discovery::Reachability::Skip
                };

                let mut pre_discovery = if bucket.from_lockfile {
                    PackageInventory::discover_from_lockfile_only(
                        &project_dir_owned,
                        bucket.include_workspace_root,
                    )?
                } else if bucket.include_workspace_members {
                    PackageInventory::discover_for_query_with_members(
                        &project_dir_owned,
                        bucket.include_workspace_root,
                        populate_lpm_dependencies,
                        reachability,
                    )?
                } else {
                    PackageInventory::discover_for_query(
                        &project_dir_owned,
                        bucket.include_workspace_root,
                        populate_lpm_dependencies,
                        reachability,
                    )?
                };
                if bucket.include_workspace_root {
                    pre_discovery.include_workspace_root_graph_with_options(
                        bucket.from_lockfile,
                        !bucket.from_lockfile && populate_lpm_dependencies,
                        reachability,
                    )?;
                }
                let is_lpm_project =
                    pre_discovery.manager == crate::commands::audit::discovery::ManagerKind::Lpm;

                if against_owned.is_some()
                    && combined.diff_fields.any()
                    && pre_discovery.manager
                        == crate::commands::audit::discovery::ManagerKind::FallbackNodeModules
                {
                    return Err(LpmError::Query(
                        "`--against` requires a lockfile in the current project.".into(),
                    ));
                }

                let pre_retain_lpm_lockfile = (!bucket.from_lockfile
                    && !bucket.keep_inventory_absent
                    && (combined.diff_fields.dependencies || combined.diff_fields.any_changed))
                    .then(|| pre_discovery.retained_lpm_lockfile_arc())
                    .flatten();
                let projection_slot = usize::from(bucket.include_workspace_root);
                if combined.diff_fields.any()
                    && taken_baseline_cache.parsed_by_workspace_root[projection_slot].is_none()
                {
                    let ref_or_path = against_owned.as_deref().ok_or_else(|| {
                        LpmError::Query(
                            "`:added` and `:changed` selectors require `--against <lockfile|git-ref>`."
                                .into(),
                        )
                    })?;
                    let input = match taken_baseline_cache.raw_input.as_ref() {
                        Some(cached) => cached.clone(),
                        None => {
                            let loaded = load_baseline_lockfile_input(&pre_discovery, ref_or_path)?;
                            taken_baseline_cache.raw_input = Some(loaded.clone());
                            loaded
                        }
                    };
                    taken_baseline_cache.parsed_by_workspace_root[projection_slot] =
                        Some(parse_baseline_lockfile(&pre_discovery, ref_or_path, input)?);
                }
                let parsed_baseline = if combined.diff_fields.any() {
                    taken_baseline_cache.parsed_by_workspace_root[projection_slot].as_ref()
                } else {
                    None
                };

                let needs_platform_probe = (!bucket.keep_inventory_absent
                    || combined.inventory_fields.any())
                    && pre_discovery.packages.iter().any(|p| {
                        p.platform_skipped
                            && matches!(
                                p.scan_mode,
                                crate::commands::audit::discovery::ScanMode::FullLocal
                                    | crate::commands::audit::discovery::ScanMode::RegistryAndStore
                            )
                    });
                let needs_store = combined.analysis
                    || combined.needs_disk_state()
                    || combined.trust
                    || needs_platform_probe;

                let mut disk_state = PackageDiskState::default();
                let mut metadata_state = QueryMetadataState::default();

                let inv = if bucket.from_lockfile {
                    let mut inv = PackageInventory::from_lockfile_only(pre_discovery);
                    if !inv.discovery.packages.is_empty() {
                        metadata_state = QueryMetadataState::load(
                            &mut inv,
                            is_lpm_project,
                            combined,
                            None,
                            true,
                            parsed_baseline,
                            pre_retain_lpm_lockfile.as_deref(),
                        )?;
                    }
                    inv
                } else if !needs_store {
                    let mut inv = PackageInventory::from_discovery_without_store(pre_discovery);
                    if !bucket.keep_inventory_absent {
                        inv.retain_installed();
                    }
                    if !inv.discovery.packages.is_empty() {
                        metadata_state = QueryMetadataState::load(
                            &mut inv,
                            is_lpm_project,
                            combined,
                            None,
                            false,
                            parsed_baseline,
                            pre_retain_lpm_lockfile.as_deref(),
                        )?;
                    }
                    inv
                } else {
                    let lpm_root = if is_lpm_project {
                        Some(lpm_common::LpmRoot::from_env()?)
                    } else {
                        None
                    };
                    let load_local =
                        |root: Option<&lpm_common::LpmRoot>| -> Result<PackageInventory, LpmError> {
                            let mut inv = PackageInventory::from_discovery_with_options(
                                pre_discovery,
                                store_version,
                                root,
                                combined.analysis,
                            );
                            if !bucket.keep_inventory_absent {
                                inv.retain_installed();
                            }
                            if inv.discovery.packages.is_empty() {
                                return Ok(inv);
                            }
                            if combined.needs_disk_state() {
                                disk_state = load_package_disk_state(
                                    &inv,
                                    root,
                                    inv.baseline_index.as_ref(),
                                    combined,
                                    bucket.keep_inventory_absent,
                                )?;
                            }
                            if combined.analysis {
                                require_complete_analysis(&inv, bucket.keep_inventory_absent)?;
                            }
                            metadata_state = QueryMetadataState::load(
                                &mut inv,
                                is_lpm_project,
                                combined,
                                root,
                                false,
                                parsed_baseline,
                                pre_retain_lpm_lockfile.as_deref(),
                            )?;
                            Ok(inv)
                        };
                    if let Some(root) = lpm_root.as_ref() {
                        lpm_common::with_shared_lock_readonly_fallback(root.store_lock(), || {
                            load_local(Some(root))
                        })?
                    } else {
                        load_local(None)?
                    }
                };

                Ok::<_, LpmError>((
                    inv,
                    is_lpm_project,
                    disk_state,
                    metadata_state,
                    taken_baseline_cache,
                ))
            })
        })
        .await
        .map_err(|error| LpmError::Internal(format!("query local loading task failed: {error}")))??;
    *baseline_cache = returned_baseline_cache;

    let external_state =
        if !bucket.from_lockfile && needs_network && !inv.discovery.packages.is_empty() {
            let mut state = load_external_package_state(
                client,
                &inv.discovery.project_root,
                &inv.discovery.packages,
                None,
                combined,
                json_output,
            )
            .await?;
            if combined.lockfile_fields.age && is_lpm_project {
                state.hydrated_publish_times =
                    hydrate_query_publish_times(client, &inv.discovery, json_output).await?;
            }
            state
        } else {
            ExternalPackageState::default()
        };

    if inv.discovery.packages.is_empty() {
        let empty = selectors
            .iter()
            .map(|_| QueryEvaluation {
                matched_indices: Vec::new(),
                undecided_count: 0,
                matched_explanations: Vec::new(),
                undecided_explanations: Vec::new(),
                mermaid_subgraph: None,
            })
            .collect();
        return Ok((inv, empty));
    }

    let root_dep_names = if needs_dependency_graph && selector_uses_root && !is_lpm_project {
        read_root_dependencies(&inv.discovery.project_root)?
    } else {
        HashSet::new()
    };
    let workspace_root_dep_names = if needs_dependency_graph
        && any_uses_workspace_root
        && let Some(workspace) = inv.discovery.workspace_root.as_ref()
    {
        read_root_dependencies(&workspace.project_root)?
    } else {
        HashSet::new()
    };

    let lockfile_facts = if combined.lockfile_fields.any() {
        build_lockfile_facts_with_publish_times(
            &inv,
            is_lpm_project,
            combined.lockfile_fields,
            bucket.from_lockfile,
            Some(&external_state.hydrated_publish_times),
        )
    } else {
        Vec::new()
    };
    let manifest_facts = if combined.manifest_fields.any() {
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
            is_vulnerable: combined
                .vulnerabilities
                .then(|| external_state.is_vulnerable(index, &pkg.name, &pkg.version)),
            is_deprecated: combined.deprecations.then(|| {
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
            diff: metadata_state.diff(index),
            inventory: metadata_state.inventory(index),
        }
    };

    let owned_graph_keys = if needs_dependency_graph {
        compute_owned_graph_keys(&inv, is_lpm_project)
    } else {
        Vec::new()
    };
    let graph_keys = if needs_dependency_graph {
        borrow_graph_keys(&inv, &owned_graph_keys)
    } else {
        Vec::new()
    };
    let dep_graph = if needs_dependency_graph {
        Some(build_query_dep_graph(
            &inv,
            is_lpm_project,
            &graph_keys,
            &root_dep_names,
            &workspace_root_dep_names,
        ))
    } else {
        None
    };
    let all_packages: HashMap<&str, PackageContext<'_>> = if needs_dependency_graph {
        graph_keys
            .iter()
            .copied()
            .enumerate()
            .map(|(index, key)| (key, make_context(index)))
            .collect()
    } else {
        HashMap::new()
    };
    let empty_graph = DepGraph::empty();
    let empty_all = HashMap::new();

    let mut evals = Vec::with_capacity(selectors.len());
    for &(selector, reqs) in selectors {
        let mut matched_indices = Vec::new();
        let mut undecided_count = 0usize;
        if selector.needs_dependency_graph() {
            let graph = dep_graph
                .as_ref()
                .expect("shared dependency graph built for bucket");
            let mut cache = EvalCache::new();
            for (index, &graph_key) in graph_keys.iter().enumerate() {
                let pkg = make_context(index);
                match evaluate_with_cache(
                    selector,
                    &pkg,
                    graph_key,
                    graph,
                    &all_packages,
                    &mut cache,
                ) {
                    Truth::True => matched_indices.push(index),
                    Truth::Unknown => undecided_count += 1,
                    Truth::False => {}
                }
            }
        } else {
            let mut cache = EvalCache::new();
            let use_cache = reqs.lockfile_fields.engine;
            for index in 0..inv.discovery.packages.len() {
                let pkg = make_context(index);
                let truth = if use_cache {
                    evaluate_with_cache(selector, &pkg, "", &empty_graph, &empty_all, &mut cache)
                } else {
                    evaluate_with_key(selector, &pkg, "", &empty_graph, &empty_all)
                };
                match truth {
                    Truth::True => matched_indices.push(index),
                    Truth::Unknown => undecided_count += 1,
                    Truth::False => {}
                }
            }
        }
        evals.push(QueryEvaluation {
            matched_indices,
            undecided_count,
            matched_explanations: Vec::new(),
            undecided_explanations: Vec::new(),
            mermaid_subgraph: None,
        });
    }

    Ok((inv, evals))
}

/// Outcome of one named query check from `package.json > lpm > queries`.
#[derive(Debug, Clone)]
pub(crate) struct NamedQueryCheckResult {
    pub(crate) name: String,
    pub(crate) selector: String,
    pub(crate) expect: String,
    pub(crate) message: Option<String>,
    pub(crate) count: usize,
    pub(crate) undecided: usize,
    pub(crate) passed: bool,
}

/// Aggregated result of evaluating `package.json > lpm > queries`.
#[derive(Debug, Clone)]
pub(crate) struct NamedChecksOutcome {
    pub(crate) results: Vec<NamedQueryCheckResult>,
    pub(crate) skipped_diff: usize,
}

/// Evaluate named query checks from `package.json > lpm > queries`.
///
/// Validates every rule's schema, selector syntax, `--from-lockfile` support,
/// and `expect` constraint up front. When `skip_diff_checks` is true (used by
/// `lpm doctor --all`), valid `:added` / `:changed` rules are skipped after
/// validation while malformed diff rules still fail.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_named_checks(
    client: &RegistryClient,
    project_dir: &Path,
    raw_queries: Option<&serde_json::Value>,
    filter_name: Option<&str>,
    from_lockfile_override: bool,
    against: Option<&str>,
    skip_diff_checks: bool,
    json_output: bool,
) -> Result<NamedChecksOutcome, LpmError> {
    let queries =
        lpm_workspace::parse_named_queries_object(raw_queries).map_err(LpmError::Query)?;
    let selected_entries: Vec<(&str, &serde_json::Value)> = match filter_name {
        Some(name) if !name.is_empty() => {
            let Some(rule) = queries.and_then(|map| map.get(name)) else {
                return Err(LpmError::NotFound(format!(
                    "named query `{name}` not found in `package.json > lpm > queries`."
                )));
            };
            vec![(name, rule)]
        }
        _ => queries
            .map(|map| {
                let mut entries: Vec<(&str, &serde_json::Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
                entries
            })
            .unwrap_or_default(),
    };

    if selected_entries.is_empty() {
        if against.is_some() {
            return Err(LpmError::Query(
                "`--against` requires a named check with `:added` or `:changed`.".into(),
            ));
        }
        return Ok(NamedChecksOutcome {
            results: Vec::new(),
            skipped_diff: 0,
        });
    }

    struct PreparedCheck<'a> {
        output_index: usize,
        name: &'a str,
        rule: lpm_workspace::NamedQueryConfig,
        selector: Selector,
        expect: ExpectConstraint,
        requirements: QueryDataRequirements,
        bucket: CheckBucketKey,
    }

    let mut prepared = Vec::with_capacity(selected_entries.len());
    let mut any_diff_check = false;
    let mut skipped_diff = 0usize;
    for (name, raw_value) in selected_entries {
        if name.trim().is_empty() {
            return Err(LpmError::Query(
                "`package.json > lpm > queries` contains an empty check name.".into(),
            ));
        }
        let rule =
            lpm_workspace::parse_named_query_config(name, raw_value).map_err(LpmError::Query)?;
        let parsed = parse_query_selector(rule.selector()).map_err(|err| {
            LpmError::Query(format!("invalid selector in named query `{name}`: {err}"))
        })?;
        let from_lockfile = from_lockfile_override || rule.from_lockfile();
        if from_lockfile
            && let Some(unsupported) = parsed
                .parsed
                .first_unsupported_capability(FROM_LOCKFILE_CAPABILITIES)
        {
            return Err(LpmError::Query(format!(
                "named query `{name}` uses `{}` which cannot be evaluated with `--from-lockfile`",
                unsupported.display_name()
            )));
        }
        let expect = ExpectConstraint::parse(rule.expect()).map_err(|err| {
            LpmError::Query(format!("invalid `expect` in named query `{name}`: {err}"))
        })?;
        let requirements = QueryDataRequirements::for_filter(Some(&parsed.parsed), false);
        if requirements.diff_fields.any() {
            if skip_diff_checks {
                skipped_diff += 1;
                continue;
            }
            any_diff_check = true;
            if against.is_none() {
                return Err(LpmError::Query(format!(
                    "named query `{name}` uses `:added` or `:changed` and requires `--against <lockfile|git-ref>`."
                )));
            }
        }
        let output_index = prepared.len();
        let bucket = CheckBucketKey {
            from_lockfile,
            keep_inventory_absent: requirements.inventory_fields.any() && !from_lockfile,
            include_workspace_root: parsed.parsed.uses_workspace_root(),
            include_workspace_members: true,
        };
        prepared.push(PreparedCheck {
            output_index,
            name,
            rule,
            selector: parsed.parsed,
            expect,
            requirements,
            bucket,
        });
    }

    if against.is_some() && !any_diff_check {
        return Err(LpmError::Query(
            "`--against` requires at least one named query with `:added` or `:changed`.".into(),
        ));
    }

    if prepared.is_empty() {
        return Ok(NamedChecksOutcome {
            results: Vec::new(),
            skipped_diff,
        });
    }

    let mut bucket_order: Vec<CheckBucketKey> = Vec::new();
    let mut bucket_indices: HashMap<CheckBucketKey, Vec<usize>> = HashMap::new();
    for (idx, check) in prepared.iter().enumerate() {
        if !bucket_indices.contains_key(&check.bucket) {
            bucket_order.push(check.bucket);
        }
        bucket_indices.entry(check.bucket).or_default().push(idx);
    }

    let mut baseline_cache = SharedBaselineCache::default();
    let mut results: Vec<Option<NamedQueryCheckResult>> = vec![None; prepared.len()];
    for bucket_key in bucket_order {
        let member_indices = &bucket_indices[&bucket_key];
        let bucket_selectors: Vec<(&Selector, QueryDataRequirements)> = member_indices
            .iter()
            .map(|&idx| (&prepared[idx].selector, prepared[idx].requirements))
            .collect();
        let (_, evals) = evaluate_selector_bucket(
            client,
            project_dir,
            bucket_key,
            &bucket_selectors,
            against,
            &mut baseline_cache,
            false,
            json_output,
        )
        .await?;
        for (&idx, eval) in member_indices.iter().zip(evals) {
            let check = &prepared[idx];
            let count = eval.matched_indices.len();
            let undecided = eval.undecided_count;
            let passed = check.expect.is_satisfied(count, undecided);
            results[check.output_index] = Some(NamedQueryCheckResult {
                name: check.name.to_owned(),
                selector: check.rule.selector().to_owned(),
                expect: check.rule.expect().to_owned(),
                message: check.rule.message().map(str::to_owned),
                count,
                undecided,
                passed,
            });
        }
    }

    Ok(NamedChecksOutcome {
        results: results.into_iter().flatten().collect(),
        skipped_diff,
    })
}

/// Entrypoint for `lpm query --check [NAME]`.
pub(crate) async fn run_checks(
    client: &RegistryClient,
    project_dir: &Path,
    filter_name: Option<&str>,
    json_output: bool,
    from_lockfile: bool,
    against: Option<&str>,
) -> Result<(), LpmError> {
    let manifest_path = project_dir.join("package.json");
    let pkg = lpm_workspace::read_package_json(&manifest_path).map_err(|error| {
        LpmError::Query(format!(
            "cannot read {} for `lpm query --check`: {error}",
            manifest_path.display()
        ))
    })?;
    let raw_queries = pkg.lpm.and_then(|lpm| lpm.queries);
    let parsed_map =
        lpm_workspace::parse_named_queries_object(raw_queries.as_ref()).map_err(LpmError::Query)?;
    if parsed_map.is_none_or(serde_json::Map::is_empty) && filter_name.is_none_or(str::is_empty) {
        if against.is_some() {
            return Err(LpmError::Query(
                "`--against` requires a named check with `:added` or `:changed`.".into(),
            ));
        }
        if json_output {
            let envelope = serde_json::json!({
                "success": true,
                "passed": 0,
                "failed": 0,
                "checks": [],
            });
            println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
        } else {
            install_ui::warn("No named queries configured in package.json > lpm > queries");
        }
        return Ok(());
    }

    let outcome = evaluate_named_checks(
        client,
        project_dir,
        raw_queries.as_ref(),
        filter_name,
        from_lockfile,
        against,
        false,
        json_output,
    )
    .await?;
    let results = outcome.results;

    let passed_count = results.iter().filter(|r| r.passed).count();
    let failed_count = results.len() - passed_count;
    let all_passed = failed_count == 0;

    if json_output {
        let checks_json: Vec<serde_json::Value> = results
            .iter()
            .map(|r| {
                let mut obj = serde_json::json!({
                    "name": r.name,
                    "selector": r.selector,
                    "expect": r.expect,
                    "passed": r.passed,
                    "count": r.count,
                    "undecided": r.undecided,
                });
                if let Some(msg) = r.message.as_deref() {
                    obj["message"] = serde_json::json!(msg);
                }
                obj
            })
            .collect();
        let mut envelope = serde_json::json!({
            "success": all_passed,
            "passed": passed_count,
            "failed": failed_count,
            "checks": checks_json,
        });
        if !all_passed {
            envelope["error_code"] = serde_json::json!("check_failed");
        }
        println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
    } else {
        for r in &results {
            let icon = if r.passed {
                install_ui::green("✓")
            } else {
                install_ui::red("✗")
            };
            let undecided_note = if r.undecided > 0 {
                format!(", {} undecided", r.undecided)
            } else {
                String::new()
            };
            println!(
                "  {} {}  {}  (matched {}{}, expected {})",
                icon,
                install_ui::terminal_line!("{}", r.name),
                install_ui::dim(&r.selector),
                r.count,
                undecided_note,
                install_ui::dim(&r.expect),
            );
            if !r.passed
                && let Some(msg) = r.message.as_deref()
            {
                println!("      {}", install_ui::dim(msg));
            }
        }
        println!();
        if all_passed {
            install_ui::done_untrusted(&format!(
                "All {} named query check(s) passed",
                results.len()
            ));
        } else {
            install_ui::warn_untrusted(&format!(
                "{} of {} named query check(s) failed",
                failed_count,
                results.len()
            ));
        }
    }

    if !all_passed {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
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

    pub(crate) fn uses_workspace_root(&self) -> bool {
        self.parsed.uses_workspace_root()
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
    explain: bool,
    against: Option<&str>,
) -> Result<(), LpmError> {
    debug_assert_ne!(
        count_mode,
        selector.is_some(),
        "clap requires a selector unless --count, and rejects both"
    );
    if explain && format != QueryFormat::List {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "`--explain` is only supported with `--format list`.".into(),
        });
    }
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
    if filter_requirements.diff_fields.any() && against.is_none() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::MissingRequiredArgument,
            message: "`:added` and `:changed` selectors require `--against <lockfile|git-ref>`."
                .into(),
        });
    }
    if against.is_some() && !filter_requirements.diff_fields.any() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "`--against` requires a diff selector (`:added` or `:changed`).".into(),
        });
    }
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
    let keep_inventory_absent = filter_requirements.inventory_fields.any() && !from_lockfile;
    let needs_dependency_graph = selector
        .as_ref()
        .is_some_and(Selector::needs_dependency_graph);
    let reachability = if from_lockfile {
        crate::commands::audit::discovery::Reachability::Skip
    } else if filter_requirements.inventory_fields.missing {
        crate::commands::audit::discovery::Reachability::Track
    } else if filter_requirements.inventory_fields.platform_skipped {
        crate::commands::audit::discovery::Reachability::TrackPlatformSkipped
    } else {
        crate::commands::audit::discovery::Reachability::Skip
    };
    let mut pre_discovery = if from_lockfile {
        PackageInventory::discover_from_lockfile_only(project_dir, include_workspace_root)?
    } else {
        PackageInventory::discover_for_query(
            project_dir,
            include_workspace_root,
            populate_lpm_dependencies,
            reachability,
        )?
    };
    if include_workspace_root {
        pre_discovery.include_workspace_root_graph_with_options(
            from_lockfile,
            !from_lockfile && populate_lpm_dependencies,
            reachability,
        )?;
    }
    let is_lpm_project =
        pre_discovery.manager == crate::commands::audit::discovery::ManagerKind::Lpm;

    if against.is_some()
        && pre_discovery.manager
            == crate::commands::audit::discovery::ManagerKind::FallbackNodeModules
    {
        return Err(LpmError::Query(
            "`--against` requires a lockfile in the current project.".into(),
        ));
    }

    // Load and parse the baseline (file read or `git show`) and capture the
    // complete pre-`retain_installed()` lockfile snapshot OUTSIDE the global
    // store lock so external subprocesses never hold the lock, omitted rows
    // stay resolvable during dependency-set diffing, and malformed baselines
    // fail even when the current inventory is empty.
    let pre_retain_lpm_lockfile = (!from_lockfile
        && !keep_inventory_absent
        && (filter_requirements.diff_fields.dependencies
            || filter_requirements.diff_fields.any_changed))
        .then(|| pre_discovery.retained_lpm_lockfile_arc())
        .flatten();
    let parsed_baseline = if filter_requirements.diff_fields.any() {
        let ref_or_path = against.expect("checked above");
        let input = load_baseline_lockfile_input(&pre_discovery, ref_or_path)?;
        Some(parse_baseline_lockfile(&pre_discovery, ref_or_path, input)?)
    } else {
        None
    };

    let lpm_root = if is_lpm_project && !from_lockfile {
        Some(lpm_common::LpmRoot::from_env()?)
    } else {
        None
    };

    let extra_display = display_requirements.without(filter_requirements);
    let needs_network_filter = filter_requirements.vulnerabilities
        || filter_requirements.deprecations
        || (!from_lockfile && filter_requirements.lockfile_fields.age);
    let selector_uses_root = selector.as_ref().is_some_and(|selector| {
        let caps = selector.capabilities();
        caps.contains(QueryCapabilities::ROOT) || caps.contains(QueryCapabilities::WORKSPACE_ROOT)
    });
    let collect_mermaid = format == QueryFormat::Mermaid;

    // When no network call is needed during filtering, keep initial loading,
    // evaluation, and matched-row display enrichment under a single shared store
    // lock so we neither re-acquire the lock nor open a TOCTOU window.
    let run_single_lock_local = !count_mode && !needs_network_filter;

    let mut disk_state = PackageDiskState::default();
    let mut metadata_state = QueryMetadataState::default();
    let mut external_state = ExternalPackageState::default();
    let mut precomputed_eval: Option<QueryEvaluation> = None;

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
                parsed_baseline.as_ref(),
                pre_retain_lpm_lockfile.as_deref(),
            )?;
            let root_dep_names = if needs_dependency_graph && selector_uses_root && !is_lpm_project
            {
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
                explain,
                collect_mermaid,
                filter_requirements,
                &disk_state,
                &metadata_state,
                &external_state,
                &root_dep_names,
                &workspace_root_dep_names,
                true,
            )?);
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
                if !keep_inventory_absent {
                    inv.retain_installed();
                }
                if inv.discovery.packages.is_empty() {
                    return Ok(inv);
                }
                if filter_requirements.needs_disk_state() {
                    disk_state = load_package_disk_state(
                        &inv,
                        root,
                        inv.baseline_index.as_ref(),
                        filter_requirements,
                        keep_inventory_absent,
                    )?;
                }
                if filter_requirements.analysis {
                    require_complete_analysis(&inv, keep_inventory_absent)?;
                }
                metadata_state = QueryMetadataState::load(
                    &mut inv,
                    is_lpm_project,
                    filter_requirements,
                    root,
                    false,
                    parsed_baseline.as_ref(),
                    pre_retain_lpm_lockfile.as_deref(),
                )?;
                let root_dep_names =
                    if needs_dependency_graph && selector_uses_root && !is_lpm_project {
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
                let eval = evaluate_selector_matches(
                    &inv,
                    is_lpm_project,
                    selector_ref,
                    needs_dependency_graph,
                    explain,
                    collect_mermaid,
                    filter_requirements,
                    &disk_state,
                    &metadata_state,
                    &external_state,
                    &root_dep_names,
                    &workspace_root_dep_names,
                    false,
                )?;
                if format == QueryFormat::List && !eval.matched_indices.is_empty() {
                    if extra_display.analysis || extra_display.needs_disk_state() {
                        enrich_local_display(
                            &mut inv,
                            &mut disk_state,
                            &eval.matched_indices,
                            root,
                            extra_display,
                        );
                    } else if !filter_requirements.analysis {
                        inv.resolve_source_paths_for(&eval.matched_indices, root);
                    }
                }
                precomputed_eval = Some(eval);
                Ok(inv)
            };

        if let Some(ref root) = lpm_root {
            lpm_common::with_shared_lock_readonly_fallback(root.store_lock(), || {
                load_and_eval(Some(root))
            })?
        } else {
            load_and_eval(None)?
        }
    } else if let Some(ref root) = lpm_root {
        let lock_path = root.store_lock();
        lpm_common::with_shared_lock_readonly_fallback(lock_path, || {
            let mut inv = PackageInventory::from_discovery_with_options(
                pre_discovery,
                store_version,
                Some(root),
                filter_requirements.analysis,
            );
            if !keep_inventory_absent {
                inv.retain_installed();
            }
            if filter_requirements.needs_disk_state() {
                disk_state = load_package_disk_state(
                    &inv,
                    Some(root),
                    inv.baseline_index.as_ref(),
                    filter_requirements,
                    keep_inventory_absent,
                )?;
            }
            if !count_mode {
                metadata_state = QueryMetadataState::load(
                    &mut inv,
                    is_lpm_project,
                    filter_requirements,
                    Some(root),
                    false,
                    parsed_baseline.as_ref(),
                    pre_retain_lpm_lockfile.as_deref(),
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
        if !keep_inventory_absent {
            inv.retain_installed();
        }
        if filter_requirements.needs_disk_state() {
            disk_state = load_package_disk_state(
                &inv,
                None,
                None,
                filter_requirements,
                keep_inventory_absent,
            )?;
        }
        if !count_mode {
            metadata_state = QueryMetadataState::load(
                &mut inv,
                is_lpm_project,
                filter_requirements,
                None,
                false,
                parsed_baseline.as_ref(),
                pre_retain_lpm_lockfile.as_deref(),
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
                output_mermaid_edges(&[], &[], &[], &[], selector_str);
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
                    emit_list_json(
                        expectation_passed,
                        selector_str,
                        0,
                        Vec::new(),
                        expectation,
                        None,
                    );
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
            require_complete_analysis(&inv, keep_inventory_absent)?;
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
            if !from_lockfile && filter_requirements.lockfile_fields.age && is_lpm_project {
                external_state.hydrated_publish_times =
                    hydrate_query_publish_times(client, &inv.discovery, json_output).await?;
            }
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

    let eval = if let Some(precomputed) = precomputed_eval {
        precomputed
    } else {
        let root_dep_names = if needs_dependency_graph && selector_uses_root && !is_lpm_project {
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
            explain,
            collect_mermaid,
            filter_requirements,
            &disk_state,
            &metadata_state,
            &external_state,
            &root_dep_names,
            &workspace_root_dep_names,
            false,
        )?
    };
    let matched_indices = eval.matched_indices;
    let undecided_count = eval.undecided_count;
    let matched_explanations = eval.matched_explanations;
    let undecided_explanations = eval.undecided_explanations;
    let mermaid_subgraph = eval.mermaid_subgraph;

    let expectation_passed =
        expectation.is_none_or(|c| c.is_satisfied(matched_indices.len(), undecided_count));

    if format == QueryFormat::Mermaid {
        let subgraph = mermaid_subgraph.unwrap_or_default();
        output_mermaid_edges(
            &matched_indices,
            &inv.discovery.packages,
            &subgraph.nodes,
            &subgraph.edges,
            selector_str,
        );
        return query_assertion_result(
            expectation,
            matched_indices.len(),
            undecided_count,
            selector_str,
            false,
        );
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
                lpm_common::with_shared_lock_readonly_fallback(root.store_lock(), || {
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
            .enumerate()
            .map(|(match_pos, &index)| {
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
                if explain && let Some(exp) = matched_explanations.get(match_pos) {
                    obj["explanation"] = explanation_to_json(exp, inv.analyses[index].as_deref());
                }
                obj
            })
            .collect();

        let undecided_json = (explain && !undecided_explanations.is_empty()).then(|| {
            undecided_explanations
                .iter()
                .map(|entry| {
                    let pkg = &inv.discovery.packages[entry.package_index];
                    let path = inv.source_paths[entry.package_index]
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
                    obj["reasons"] = serde_json::json!(entry.reasons);
                    obj
                })
                .collect::<Vec<_>>()
        });

        emit_list_json(
            expectation_passed,
            selector_str,
            undecided_count,
            json_results,
            expectation,
            undecided_json,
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
            if explain {
                print_human_undecided_explanations(&inv, &undecided_explanations);
            }
        }
    } else {
        for (match_pos, &index) in matched_indices.iter().enumerate() {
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
            if explain && let Some(exp) = matched_explanations.get(match_pos) {
                print_human_match_explanation(exp, inv.analyses[index].as_deref());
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
        if explain && !undecided_explanations.is_empty() {
            print_human_undecided_explanations(&inv, &undecided_explanations);
        }
    }

    query_assertion_result(
        expectation,
        matched_indices.len(),
        undecided_count,
        selector_str,
        json_output,
    )
}

#[derive(Default)]
struct MermaidSubgraph {
    nodes: Vec<usize>,
    edges: Vec<(usize, usize)>,
}

struct QueryEvaluation {
    matched_indices: Vec<usize>,
    undecided_count: usize,
    matched_explanations: Vec<MatchedExplanation>,
    undecided_explanations: Vec<UndecidedExplanation>,
    mermaid_subgraph: Option<MermaidSubgraph>,
}

struct MatchedExplanation {
    path_from_root: Option<Vec<String>>,
    matched_predicates: Vec<String>,
    matched_behavioral_tags: Vec<PseudoClass>,
}

struct UndecidedExplanation {
    package_index: usize,
    reasons: Vec<String>,
}

fn is_confirmed_absent_package(inv: &PackageInventory, index: usize) -> bool {
    use crate::commands::audit::discovery::{Installation, ManagerKind, ScanMode};
    let pkg = &inv.discovery.packages[index];
    if inv.discovery.manager == ManagerKind::Lpm {
        pkg.installed == Some(Installation::Absent)
            || inv.not_installed.get(index).copied().unwrap_or(false)
    } else {
        matches!(
            pkg.scan_mode,
            ScanMode::LocalMissing | ScanMode::NotInstalled
        ) || inv.not_installed.get(index).copied().unwrap_or(false)
    }
}

fn is_uncertain_or_absent_for_graph(inv: &PackageInventory, index: usize) -> bool {
    let pkg = &inv.discovery.packages[index];
    crate::commands::audit::discovery::is_uncertain_or_absent_for_graph(inv.discovery.manager, pkg)
        || inv.not_installed.get(index).copied().unwrap_or(false)
}

fn compute_owned_graph_keys(inv: &PackageInventory, is_lpm_project: bool) -> Vec<String> {
    if is_lpm_project {
        return inv
            .discovery
            .packages
            .iter()
            .map(|package| package.analysis_key())
            .collect();
    }
    let mut path_counts: HashMap<&str, usize> = HashMap::new();
    for pkg in &inv.discovery.packages {
        *path_counts.entry(pkg.path.as_str()).or_insert(0) += 1;
    }
    if !path_counts.values().any(|&count| count > 1) {
        return Vec::new();
    }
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
}

fn borrow_graph_keys<'a>(inv: &'a PackageInventory, owned: &'a [String]) -> Vec<&'a str> {
    if !owned.is_empty() {
        owned.iter().map(String::as_str).collect()
    } else {
        inv.discovery
            .packages
            .iter()
            .map(|package| package.path.as_str())
            .collect()
    }
}

fn build_query_dep_graph<'a>(
    inv: &'a PackageInventory,
    is_lpm_project: bool,
    graph_keys: &[&'a str],
    root_dep_names: &HashSet<String>,
    workspace_root_dep_names: &'a HashSet<String>,
) -> DepGraph<'a> {
    let lockfile = is_lpm_project
        .then(|| inv.discovery.retained_lpm_lockfile())
        .flatten();
    let mut dep_graph = if let Some(lf) = lockfile {
        let mut graph =
            DepGraph::from_lpm_instances(&lf.packages, graph_keys, &lf.root_resolutions);
        if !inv.discovery.workspace_members.is_empty() {
            let key_by_instance: HashMap<_, _> = lf
                .packages
                .iter()
                .zip(graph_keys.iter().copied())
                .filter_map(|(package, key)| package.instance_id.map(|id| (id, key)))
                .collect();
            let mut keys_by_coords: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
            for (package, key) in lf.packages.iter().zip(graph_keys.iter().copied()) {
                keys_by_coords
                    .entry((&package.name, &package.version))
                    .or_default()
                    .push(key);
            }
            for member in &inv.discovery.workspace_members {
                for resolution in member.lockfile.root_resolutions.values() {
                    let resolved_id = resolution
                        .instance_id
                        .map(|id| member.instance_id_remap.get(&id).copied().unwrap_or(id));
                    let key = resolved_id
                        .and_then(|id| key_by_instance.get(&id).copied())
                        .or_else(|| {
                            keys_by_coords
                                .get(&(resolution.package.as_str(), resolution.version.as_str()))
                                .and_then(|keys| keys.first().copied())
                        });
                    if let Some(key) = key {
                        graph.root_deps.insert(key);
                    }
                }
            }
        }
        graph
    } else {
        let dep_graph_entries: Vec<DepGraphEntry<'a>> = inv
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
        let snapshot_key_refs: Vec<Option<&'a str>> = inv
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
                classify_foreign_root_membership(inv, root_dep_names, graph_keys);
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
                    classify_foreign_root_membership(inv, workspace_root_dep_names, graph_keys);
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

    let uncertain_installs: HashSet<&'a str> = graph_keys
        .iter()
        .copied()
        .enumerate()
        .filter(|&(index, _)| is_uncertain_or_absent_for_graph(inv, index))
        .map(|(_, key)| key)
        .collect();
    if !uncertain_installs.is_empty() {
        dep_graph.set_uncertain_installs(uncertain_installs);
    }

    dep_graph
}

#[allow(clippy::too_many_arguments)]
fn evaluate_selector_matches(
    inv: &PackageInventory,
    is_lpm_project: bool,
    selector: &Selector,
    needs_dependency_graph: bool,
    explain: bool,
    collect_mermaid: bool,
    filter_requirements: QueryDataRequirements,
    disk_state: &PackageDiskState,
    metadata_state: &QueryMetadataState,
    external_state: &ExternalPackageState,
    root_dep_names: &HashSet<String>,
    workspace_root_dep_names: &HashSet<String>,
    from_lockfile: bool,
) -> Result<QueryEvaluation, LpmError> {
    let lockfile_facts = if filter_requirements.lockfile_fields.any() {
        build_lockfile_facts_with_publish_times(
            inv,
            is_lpm_project,
            filter_requirements.lockfile_fields,
            from_lockfile,
            Some(&external_state.hydrated_publish_times),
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
            diff: metadata_state.diff(index),
            inventory: metadata_state.inventory(index),
        }
    };

    if !needs_dependency_graph {
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();
        let mut matched_indices = Vec::new();
        let mut undecided_indices = Vec::new();
        let mut cache = EvalCache::new();
        let use_cache = filter_requirements.lockfile_fields.engine || explain;
        for index in 0..inv.discovery.packages.len() {
            let pkg = make_context(index);
            let truth = if use_cache {
                evaluate_with_cache(selector, &pkg, "", &empty_graph, &empty_all, &mut cache)
            } else {
                evaluate_with_key(selector, &pkg, "", &empty_graph, &empty_all)
            };
            match truth {
                Truth::True => matched_indices.push(index),
                Truth::Unknown => undecided_indices.push(index),
                Truth::False => {}
            }
        }

        let mut matched_explanations = Vec::new();
        let mut undecided_explanations = Vec::new();
        let mut mermaid_subgraph = None;

        if explain && (!matched_indices.is_empty() || !undecided_indices.is_empty()) {
            let (owned_keys, dep_graph_opt) = if !matched_indices.is_empty() {
                let explain_roots = if is_lpm_project {
                    HashSet::new()
                } else {
                    read_root_dependencies_optional(&inv.discovery.project_root)?
                };
                let explain_ws_roots =
                    if let Some(workspace) = inv.discovery.workspace_root.as_ref() {
                        read_root_dependencies_optional(&workspace.project_root)?
                    } else {
                        HashSet::new()
                    };
                let owned = compute_owned_graph_keys(inv, is_lpm_project);
                (owned, Some((explain_roots, explain_ws_roots)))
            } else {
                (Vec::new(), None)
            };

            let path_data = dep_graph_opt.as_ref().map(|(roots, ws_roots)| {
                let graph_keys = borrow_graph_keys(inv, &owned_keys);
                let dep_graph =
                    build_query_dep_graph(inv, is_lpm_project, &graph_keys, roots, ws_roots);
                let tree = RootPathTree::build(&dep_graph);
                let key_to_index: HashMap<&str, usize> = graph_keys
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(i, k)| (k, i))
                    .collect();
                (graph_keys, tree, key_to_index)
            });

            matched_explanations.reserve(matched_indices.len());
            for &index in &matched_indices {
                let pkg = make_context(index);
                let exp =
                    explain_with_cache(selector, &pkg, "", &empty_graph, &empty_all, &mut cache);
                let path_from_root =
                    path_data
                        .as_ref()
                        .and_then(|(graph_keys, tree, key_to_index)| {
                            format_root_path(inv, tree, key_to_index, graph_keys[index])
                        });
                matched_explanations.push(MatchedExplanation {
                    path_from_root,
                    matched_predicates: exp.matched_predicates,
                    matched_behavioral_tags: exp.matched_behavioral_tags,
                });
            }
            undecided_explanations.reserve(undecided_indices.len());
            for &index in &undecided_indices {
                let pkg = make_context(index);
                let exp =
                    explain_with_cache(selector, &pkg, "", &empty_graph, &empty_all, &mut cache);
                undecided_explanations.push(UndecidedExplanation {
                    package_index: index,
                    reasons: exp.unknown_reasons,
                });
            }
        }

        if collect_mermaid && !matched_indices.is_empty() {
            let empty_roots = HashSet::new();
            let owned_keys = compute_owned_graph_keys(inv, is_lpm_project);
            let graph_keys = borrow_graph_keys(inv, &owned_keys);
            let dep_graph =
                build_query_dep_graph(inv, is_lpm_project, &graph_keys, &empty_roots, &empty_roots);
            mermaid_subgraph = Some(mermaid_graph_from_dep_graph(
                &matched_indices,
                &graph_keys,
                &dep_graph,
            ));
        }

        return Ok(QueryEvaluation {
            matched_indices,
            undecided_count: undecided_indices.len(),
            matched_explanations,
            undecided_explanations,
            mermaid_subgraph,
        });
    }

    let owned_graph_keys = compute_owned_graph_keys(inv, is_lpm_project);
    let graph_keys = borrow_graph_keys(inv, &owned_graph_keys);
    let mut dep_graph = build_query_dep_graph(
        inv,
        is_lpm_project,
        &graph_keys,
        root_dep_names,
        workspace_root_dep_names,
    );

    let all_packages: HashMap<&str, PackageContext<'_>> = graph_keys
        .iter()
        .copied()
        .enumerate()
        .map(|(index, key)| (key, make_context(index)))
        .collect();

    let mut cache = EvalCache::new();
    let mut matched_indices = Vec::new();
    let mut undecided_indices = Vec::new();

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
            Truth::Unknown => undecided_indices.push(index),
            Truth::False => {}
        }
    }

    let mut matched_explanations = Vec::new();
    let mut undecided_explanations = Vec::new();
    if explain && (!matched_indices.is_empty() || !undecided_indices.is_empty()) {
        matched_explanations.reserve(matched_indices.len());
        for &index in &matched_indices {
            let graph_key = graph_keys[index];
            let pkg = make_context(index);
            let exp = explain_with_cache(
                selector,
                &pkg,
                graph_key,
                &dep_graph,
                &all_packages,
                &mut cache,
            );
            matched_explanations.push(MatchedExplanation {
                path_from_root: None,
                matched_predicates: exp.matched_predicates,
                matched_behavioral_tags: exp.matched_behavioral_tags,
            });
        }
        undecided_explanations.reserve(undecided_indices.len());
        for &index in &undecided_indices {
            let graph_key = graph_keys[index];
            let pkg = make_context(index);
            let exp = explain_with_cache(
                selector,
                &pkg,
                graph_key,
                &dep_graph,
                &all_packages,
                &mut cache,
            );
            undecided_explanations.push(UndecidedExplanation {
                package_index: index,
                reasons: exp.unknown_reasons,
            });
        }

        if !matched_indices.is_empty() {
            let key_to_index: HashMap<&str, usize> = graph_keys
                .iter()
                .copied()
                .enumerate()
                .map(|(i, k)| (k, i))
                .collect();
            if !is_lpm_project && root_dep_names.is_empty() {
                let extra_roots = read_root_dependencies_optional(&inv.discovery.project_root)?;
                let extra_ws_roots = if workspace_root_dep_names.is_empty()
                    && let Some(workspace) = inv.discovery.workspace_root.as_ref()
                {
                    read_root_dependencies_optional(&workspace.project_root)?
                } else {
                    workspace_root_dep_names.clone()
                };
                if !extra_roots.is_empty() {
                    let (definite_roots, uncertain_roots) =
                        classify_foreign_root_membership(inv, &extra_roots, &graph_keys);
                    dep_graph.set_root_deps(definite_roots);
                    dep_graph.set_uncertain_root_deps(uncertain_roots);
                }
                if inv.discovery.workspace_root.is_some() {
                    if !extra_ws_roots.is_empty() {
                        let (definite_ws, uncertain_ws) =
                            classify_foreign_root_membership(inv, &extra_ws_roots, &graph_keys);
                        dep_graph.set_workspace_root_deps(definite_ws);
                        dep_graph.set_uncertain_workspace_root_deps(uncertain_ws);
                    }
                } else {
                    dep_graph.set_workspace_root_deps(dep_graph.root_deps.clone());
                    dep_graph
                        .set_uncertain_workspace_root_deps(dep_graph.uncertain_root_deps.clone());
                }
            }
            let root_paths = RootPathTree::build(&dep_graph);
            for (exp, &index) in matched_explanations.iter_mut().zip(&matched_indices) {
                exp.path_from_root =
                    format_root_path(inv, &root_paths, &key_to_index, graph_keys[index]);
            }
        }
    }

    let mermaid_subgraph = (collect_mermaid && !matched_indices.is_empty())
        .then(|| mermaid_graph_from_dep_graph(&matched_indices, &graph_keys, &dep_graph));

    Ok(QueryEvaluation {
        matched_indices,
        undecided_count: undecided_indices.len(),
        matched_explanations,
        undecided_explanations,
        mermaid_subgraph,
    })
}

fn format_root_path<'a>(
    inv: &PackageInventory,
    tree: &RootPathTree<'a>,
    key_to_index: &HashMap<&'a str, usize>,
    target_key: &'a str,
) -> Option<Vec<String>> {
    let (origin, chain) = tree.shortest_path(target_key)?;
    let mut rendered = Vec::with_capacity(chain.len() + 1);
    rendered.push(origin.display_label().to_owned());
    for key in chain {
        if let Some(&idx) = key_to_index.get(key) {
            let pkg = &inv.discovery.packages[idx];
            rendered.push(format!("{}@{}", pkg.name, pkg.version));
        }
    }
    Some(rendered)
}

fn explanation_to_json(
    exp: &MatchedExplanation,
    analysis: Option<&PackageAnalysis>,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    if let Some(path) = exp.path_from_root.as_ref() {
        obj.insert("path_from_root".to_owned(), serde_json::json!(path));
    }
    obj.insert(
        "matched_predicates".to_owned(),
        serde_json::json!(exp.matched_predicates),
    );
    if let Some(analysis) = analysis
        && !exp.matched_behavioral_tags.is_empty()
    {
        let mut tag_files = serde_json::Map::new();
        for &tag in &exp.matched_behavioral_tags {
            if let Some(tag_key) = tag.tag_key()
                && let Some(info) = analysis.meta.tag_files.get(tag_key)
            {
                let files: Vec<&str> = info
                    .files
                    .iter()
                    .take(EXPLAIN_TAG_FILES_LIMIT)
                    .map(String::as_str)
                    .collect();
                let mut entry = serde_json::json!({
                    "files": files,
                    "file_count": info.file_count,
                });
                if info.tests_only {
                    entry["tests_only"] = serde_json::json!(true);
                }
                tag_files.insert(tag.display_name().to_owned(), entry);
            }
        }
        if !tag_files.is_empty() {
            obj.insert("tag_files".to_owned(), serde_json::Value::Object(tag_files));
        }
    }
    serde_json::Value::Object(obj)
}

fn print_human_match_explanation(exp: &MatchedExplanation, analysis: Option<&PackageAnalysis>) {
    if let Some(path) = exp.path_from_root.as_ref() {
        println!(
            "      {} {}",
            install_ui::dim("path:"),
            install_ui::dim(&path.join(" -> "))
        );
    }
    if !exp.matched_predicates.is_empty() {
        println!(
            "      {} {}",
            install_ui::dim("matched:"),
            install_ui::dim(&exp.matched_predicates.join(", "))
        );
    }
    if let Some(analysis) = analysis {
        for &tag in &exp.matched_behavioral_tags {
            if let Some(tag_key) = tag.tag_key()
                && let Some(info) = analysis.meta.tag_files.get(tag_key)
                && !info.files.is_empty()
            {
                let shown: Vec<&str> = info
                    .files
                    .iter()
                    .take(EXPLAIN_TAG_FILES_LIMIT)
                    .map(String::as_str)
                    .collect();
                let extra = info.file_count.saturating_sub(shown.len());
                let suffix = if extra > 0 {
                    format!(" (+{extra} more)")
                } else {
                    String::new()
                };
                println!(
                    "      {} {}: {}{}",
                    install_ui::dim("evidence:"),
                    install_ui::dim(tag.display_name()),
                    install_ui::dim(&shown.join(", ")),
                    install_ui::dim(&suffix),
                );
            }
        }
    }
}

fn print_human_undecided_explanations(inv: &PackageInventory, undecided: &[UndecidedExplanation]) {
    const MAX_SHOWN: usize = 10;
    for entry in undecided.iter().take(MAX_SHOWN) {
        let pkg = &inv.discovery.packages[entry.package_index];
        let reason = if entry.reasons.is_empty() {
            "missing required metadata".to_owned()
        } else {
            entry.reasons.join("; ")
        };
        println!(
            "{}",
            crate::install_ui::terminal_line!(
                "    {}@{}: {}",
                &pkg.name,
                &pkg.version,
                install_ui::dim(&reason)
            )
        );
    }
    if undecided.len() > MAX_SHOWN {
        println!(
            "    {}",
            install_ui::dim(&format!(
                "... and {} more undecided packages",
                undecided.len() - MAX_SHOWN
            ))
        );
    }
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
    undecided_packages: Option<Vec<serde_json::Value>>,
) {
    let mut envelope = serde_json::json!({
        "success": success,
        "selector": selector,
        "count": packages.len(),
        "undecided": undecided,
        "packages": packages,
    });
    if let Some(undecided_list) = undecided_packages {
        envelope["undecided_packages"] = serde_json::Value::Array(undecided_list);
    }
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

fn require_complete_analysis(
    inventory: &PackageInventory,
    allow_absent_inventory: bool,
) -> Result<(), LpmError> {
    for (index, (package, analysis)) in inventory
        .discovery
        .packages
        .iter()
        .zip(&inventory.analyses)
        .enumerate()
    {
        if allow_absent_inventory && is_confirmed_absent_package(inventory, index) {
            continue;
        }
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
struct HydratedPublishTimes {
    published_at_secs: HashMap<(String, String, String), i64>,
    unavailable_reasons: HashMap<(String, String, String), String>,
}

#[derive(Default)]
struct ExternalPackageState {
    vulnerable_versions: HashMap<String, HashSet<String>>,
    /// For each discovered package, whether it is an LPM package that OSV
    /// flags through its own direct npm dependencies.
    vulnerable_through_dependencies: Vec<bool>,
    deprecated_versions: HashMap<String, HashSet<String>>,
    hydrated_publish_times: HydratedPublishTimes,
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

async fn hydrate_query_publish_times(
    client: &RegistryClient,
    discovery: &crate::commands::audit::discovery::DiscoveryResult,
    json_output: bool,
) -> Result<HydratedPublishTimes, LpmError> {
    let Some(lockfile) = discovery.retained_lpm_lockfile() else {
        return Ok(HydratedPublishTimes::default());
    };
    hydrate_lockfile_publish_times(client, &discovery.project_root, lockfile, json_output).await
}

async fn hydrate_lockfile_publish_times(
    client: &RegistryClient,
    project_root: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    json_output: bool,
) -> Result<HydratedPublishTimes, LpmError> {
    use crate::npm_public_source::{
        NpmMetadataSource, is_lpm_registry_origin, locked_package_npm_metadata_source,
    };
    use futures::StreamExt as _;

    let mut npm_targets: HashMap<(String, NpmMetadataSource), Vec<(String, String)>> =
        HashMap::new();
    let mut lpm_targets: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut reads = crate::commands::registry_reads::RegistryReads::NONE;

    for lp in &lockfile.packages {
        if lp.registry_published_at.is_some() {
            continue;
        }
        let source_key = lp.source.clone().unwrap_or_default();
        if lp.name.starts_with("@lpm.dev/") {
            if lp
                .source
                .as_deref()
                .and_then(|s| s.strip_prefix("registry+"))
                .is_some_and(|origin| is_lpm_registry_origin(origin, client))
            {
                reads.lpm = true;
                lpm_targets
                    .entry(lp.name.clone())
                    .or_default()
                    .push((source_key, lp.version.clone()));
            }
            continue;
        }
        // Only query endpoints explicitly allowed by `locked_package_npm_metadata_source`
        // so private or custom-registry package names are never disclosed to public npm.
        if let Some(source) = locked_package_npm_metadata_source(lp, client) {
            match source {
                NpmMetadataSource::PublicNpm => reads.npm = true,
                NpmMetadataSource::ConfiguredRegistry => reads.lpm = true,
            }
            npm_targets
                .entry((lp.name.clone(), source))
                .or_default()
                .push((source_key, lp.version.clone()));
        }
    }

    if npm_targets.is_empty() && lpm_targets.is_empty() {
        return Ok(HydratedPublishTimes::default());
    }

    let read_context = crate::commands::registry_reads::prepare_registry_read_context(
        client,
        project_root,
        reads,
    )?;
    if !json_output {
        read_context.announce();
    }
    let effective_client = &read_context.client;

    let mut out = HydratedPublishTimes::default();

    const CONCURRENCY: usize = 16;
    let npm_results: Vec<_> = futures::stream::iter(npm_targets.into_iter().map(
        |((name, source), entries)| async move {
            let result = match source {
                NpmMetadataSource::PublicNpm => {
                    effective_client
                        .get_npm_release_times_routed_full_with_hint(
                            &name,
                            lpm_registry::UpstreamRoute::NpmDirect,
                            None,
                            None,
                        )
                        .await
                }
                NpmMetadataSource::ConfiguredRegistry => effective_client
                    .get_npm_release_times_proxy_only(&name)
                    .await
                    .map(std::sync::Arc::new),
            };
            ((name, source), entries, result)
        },
    ))
    .buffer_unordered(CONCURRENCY)
    .collect()
    .await;

    for ((name, _), entries, result) in npm_results {
        match result {
            Ok(rt) => {
                for (source_key, version) in entries {
                    if let Some(secs) = rt
                        .time
                        .get(&version)
                        .and_then(|raw| query::parse_rfc3339_unix_secs(raw))
                    {
                        out.published_at_secs
                            .insert((source_key, name.clone(), version), secs);
                    } else {
                        out.unavailable_reasons.insert(
                            (source_key, name.clone(), version),
                            "registry metadata omitted publish timestamp for this version"
                                .to_string(),
                        );
                    }
                }
            }
            Err(_) => {
                for (source_key, version) in entries {
                    out.unavailable_reasons.insert(
                        (source_key, name.clone(), version),
                        "publish timestamp lookup failed".to_string(),
                    );
                }
            }
        }
    }

    use futures::TryStreamExt as _;
    type LpmHydrationEntry = (String, Vec<(String, String)>, lpm_registry::PackageMetadata);
    let lpm_results: Vec<LpmHydrationEntry> =
        futures::stream::iter(lpm_targets.into_iter().map(|(name, entries)| async move {
            let parsed = lpm_common::PackageName::parse(&name)?;
            let meta = effective_client.get_package_metadata(&parsed).await?;
            Ok::<LpmHydrationEntry, LpmError>((name, entries, meta))
        }))
        .buffer_unordered(CONCURRENCY)
        .try_collect()
        .await?;

    for (name, entries, meta) in lpm_results {
        for (source_key, version) in entries {
            if let Some(secs) = meta
                .time
                .get(&version)
                .and_then(|raw| query::parse_rfc3339_unix_secs(raw))
            {
                out.published_at_secs
                    .insert((source_key, name.clone(), version), secs);
            } else {
                out.unavailable_reasons.insert(
                    (source_key, name.clone(), version),
                    "registry metadata omitted publish timestamp for this version".to_string(),
                );
            }
        }
    }

    Ok(out)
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
        let routed = futures::stream::iter(npm_names.into_iter().map(|name| {
            let context = &context;
            async move {
                let (_, metadata) =
                    crate::commands::registry_reads::fetch_routed_package_metadata(context, &name)
                        .await?;
                Ok::<_, LpmError>((name, metadata))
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

fn read_root_dependencies_optional(project_dir: &Path) -> Result<HashSet<String>, LpmError> {
    match read_root_dependencies(project_dir) {
        Ok(deps) => Ok(deps),
        Err(LpmError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(LpmError::NotFound(_)) => Ok(HashSet::new()),
        Err(err) => Err(err),
    }
}

/// Scope, trust, diff, inventory, and clock metadata loaded lazily for query selectors.
#[derive(Default)]
struct QueryMetadataState {
    scopes: Vec<PackageScopeFacts>,
    trusted: Vec<Option<bool>>,
    now_unix_secs: Option<i64>,
    diff: Vec<PackageDiffFacts>,
    inventory: Vec<PackageInventoryFacts>,
}

impl QueryMetadataState {
    fn load(
        inv: &mut PackageInventory,
        is_lpm_project: bool,
        requirements: QueryDataRequirements,
        lpm_root: Option<&lpm_common::LpmRoot>,
        from_lockfile: bool,
        parsed_baseline: Option<&ParsedBaselineLockfile>,
        pre_retain_lpm_lockfile: Option<&lpm_lockfile::Lockfile>,
    ) -> Result<Self, LpmError> {
        let mut scope_fields = requirements.scope_fields;
        if requirements.inventory_fields.missing {
            scope_fields.prod_dev = true;
        }
        let scopes = if scope_fields.any() {
            build_scope_facts(inv, is_lpm_project, scope_fields)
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
        let diff = if requirements.diff_fields.any() {
            let baseline = parsed_baseline.ok_or_else(|| {
                LpmError::Query(
                    "`:added` and `:changed` selectors require `--against <lockfile|git-ref>`."
                        .into(),
                )
            })?;
            load_diff_facts(
                inv,
                is_lpm_project,
                baseline,
                requirements.diff_fields,
                pre_retain_lpm_lockfile,
            )?
        } else {
            Vec::new()
        };
        let inventory = if requirements.inventory_fields.any() {
            build_inventory_facts(inv, is_lpm_project, &scopes)
        } else {
            Vec::new()
        };
        Ok(Self {
            scopes,
            trusted,
            now_unix_secs,
            diff,
            inventory,
        })
    }

    fn scope(&self, index: usize) -> Option<&PackageScopeFacts> {
        self.scopes.get(index)
    }

    fn is_trusted(&self, index: usize) -> Option<bool> {
        self.trusted.get(index).copied().flatten()
    }

    fn diff(&self, index: usize) -> Option<&PackageDiffFacts> {
        self.diff.get(index)
    }

    fn inventory(&self, index: usize) -> Option<&PackageInventoryFacts> {
        self.inventory.get(index)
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
pub(crate) fn classify_foreign_root_membership<'a>(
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

fn merge_lpm_package_scope(
    existing: crate::commands::manifest_metadata::graph::LpmPackageScope,
    incoming: crate::commands::manifest_metadata::graph::LpmPackageScope,
) -> crate::commands::manifest_metadata::graph::LpmPackageScope {
    let merge_or_true = |a: Option<bool>, b: Option<bool>| match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    };
    let merge_required_wins = |a: Option<bool>, b: Option<bool>| match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, None) => None,
    };
    let (is_prod, is_dev) = match (
        existing.is_prod,
        existing.is_dev,
        incoming.is_prod,
        incoming.is_dev,
    ) {
        (Some(true), _, _, _) | (_, _, Some(true), _) => (Some(true), Some(false)),
        (_, Some(true), _, _) | (_, _, _, Some(true)) => (Some(false), Some(true)),
        (a_prod, a_dev, b_prod, b_dev) => (a_prod.or(b_prod), a_dev.or(b_dev)),
    };
    crate::commands::manifest_metadata::graph::LpmPackageScope {
        is_prod,
        is_dev,
        is_optional: merge_required_wins(existing.is_optional, incoming.is_optional),
        is_peer: merge_or_true(existing.is_peer, incoming.is_peer),
        is_direct: merge_or_true(existing.is_direct, incoming.is_direct),
    }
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
        if !inv.discovery.workspace_members.is_empty() {
            let index_by_instance: HashMap<_, _> = lockfile
                .packages
                .iter()
                .enumerate()
                .filter_map(|(idx, lp)| lp.instance_id.map(|id| (id, idx)))
                .collect();
            let mut indices_by_fallback: HashMap<_, Vec<usize>> = HashMap::new();
            for (idx, lp) in lockfile.packages.iter().enumerate() {
                indices_by_fallback
                    .entry((
                        lp.name.as_str(),
                        lp.version.as_str(),
                        lp.integrity.as_deref(),
                        lp.source.as_deref(),
                        lp.dependencies.as_slice(),
                    ))
                    .or_default()
                    .push(idx);
            }
            for member in &inv.discovery.workspace_members {
                let member_scopes =
                    crate::commands::manifest_metadata::graph::lpm_package_scopes_for(
                        &member.lockfile,
                        lpm_fields,
                        || {
                            crate::commands::manifest_metadata::read_json_file(
                                &member.project_root.join("package.json"),
                            )
                            .ok()
                        },
                    );
                for (member_lp, member_scope) in member.lockfile.packages.iter().zip(member_scopes)
                {
                    let resolved_id = member_lp
                        .instance_id
                        .map(|id| member.instance_id_remap.get(&id).copied().unwrap_or(id));
                    if let Some(&idx) = resolved_id.and_then(|id| index_by_instance.get(&id)) {
                        scopes[idx] = merge_lpm_package_scope(scopes[idx], member_scope);
                    } else if let Some(indices) = indices_by_fallback.get(&(
                        member_lp.name.as_str(),
                        member_lp.version.as_str(),
                        member_lp.integrity.as_deref(),
                        member_lp.source.as_deref(),
                        member_lp.dependencies.as_slice(),
                    )) {
                        for &idx in indices {
                            scopes[idx] = merge_lpm_package_scope(scopes[idx], member_scope);
                        }
                    }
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

#[cfg(test)]
fn build_lockfile_facts<'a>(
    inv: &'a PackageInventory,
    is_lpm_project: bool,
    fields: LockfileFieldRequirements,
    from_lockfile: bool,
) -> Vec<PackageLockfileFacts<'a>> {
    build_lockfile_facts_with_publish_times(inv, is_lpm_project, fields, from_lockfile, None)
}

fn build_lockfile_facts_with_publish_times<'a>(
    inv: &'a PackageInventory,
    is_lpm_project: bool,
    fields: LockfileFieldRequirements,
    from_lockfile: bool,
    hydrated_publish_times: Option<&'a HydratedPublishTimes>,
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
        let ws_added_indices: HashSet<usize> = if fields.overridden {
            inv.discovery
                .workspace_root
                .as_ref()
                .filter(|ws| !ws.added_keys.is_empty())
                .map(|ws| {
                    packages
                        .iter()
                        .enumerate()
                        .filter(|(_, pkg)| ws.added_keys.contains(&pkg.analysis_key()))
                        .map(|(idx, _)| idx)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        let override_lookup = fields.overridden.then(|| {
            build_lpm_override_lookup(
                lf,
                (!ws_added_indices.is_empty()).then_some(&ws_added_indices),
            )
        });
        let ws_override_lookup = fields
            .overridden
            .then(|| {
                inv.discovery
                    .workspace_root
                    .as_ref()
                    .filter(|_| !ws_added_indices.is_empty())
                    .map(|ws| {
                        let lookup = build_lpm_override_lookup(&ws.lockfile, None);
                        let row_index: HashMap<_, usize> = ws
                            .lockfile
                            .packages
                            .iter()
                            .enumerate()
                            .map(|(idx, p)| {
                                (
                                    (
                                        p.instance_id,
                                        p.name.as_str(),
                                        p.version.as_str(),
                                        p.source.as_deref(),
                                    ),
                                    idx,
                                )
                            })
                            .collect();
                        (lookup, row_index)
                    })
            })
            .flatten();

        return packages
            .iter()
            .zip(&lf.packages)
            .enumerate()
            .map(|(pkg_index, (pkg, lp))| {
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
                let is_overridden = if let Some((ws_lookup, ws_row_index)) =
                    ws_override_lookup.as_ref()
                    && ws_added_indices.contains(&pkg_index)
                {
                    let ws_idx = ws_row_index
                        .get(&(
                            lp.instance_id,
                            lp.name.as_str(),
                            lp.version.as_str(),
                            lp.source.as_deref(),
                        ))
                        .copied()
                        .unwrap_or(usize::MAX);
                    ws_lookup.is_overridden(ws_idx, lp)
                } else {
                    override_lookup
                        .as_ref()
                        .and_then(|lookup| lookup.is_overridden(pkg_index, lp))
                };

                let source_key = lp.source.clone().unwrap_or_default();
                let published_at_secs = fields
                    .age
                    .then(|| {
                        lp.registry_published_at
                            .as_deref()
                            .and_then(query::parse_rfc3339_unix_secs)
                            .or_else(|| {
                                hydrated_publish_times.and_then(|h| {
                                    h.published_at_secs
                                        .get(&(
                                            source_key.clone(),
                                            lp.name.clone(),
                                            lp.version.clone(),
                                        ))
                                        .copied()
                                })
                            })
                    })
                    .flatten();
                let publish_time_unavailable_reason = if fields.age && published_at_secs.is_none()
                {
                    if from_lockfile {
                        Some("publish timestamp not recorded in lockfile (--from-lockfile is offline)")
                    } else if let Some(reason) = hydrated_publish_times.and_then(|h| {
                        h.unavailable_reasons
                            .get(&(source_key, lp.name.clone(), lp.version.clone()))
                            .map(String::as_str)
                    }) {
                        Some(reason)
                    } else if lp
                        .source
                        .as_deref()
                        .is_some_and(|source| !source.starts_with("registry+"))
                    {
                        Some("publish timestamp unavailable for non-registry dependency")
                    } else if lp.source.is_some() {
                        Some("publish timestamp not fetched for non-public registry source")
                    } else {
                        Some("publish timestamp not recorded in lockfile")
                    }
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
                    published_at_secs,
                    publish_time_unavailable_reason,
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
                    is_overridden,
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
                publish_time_unavailable_reason: fields
                    .age
                    .then_some("publish timestamp not recorded in lockfile"),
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
                is_overridden: None,
            }
        })
        .collect()
}

struct LpmOverrideLookup<'a> {
    known: bool,
    entries_by_target: HashMap<String, Vec<lpm_resolver::OverrideEntry>>,
    parent_versions_by_index:
        HashMap<usize, HashMap<&'a str, Vec<Option<lpm_resolver::NpmVersion>>>>,
}

fn build_lpm_override_lookup<'a>(
    lf: &'a lpm_lockfile::Lockfile,
    excluded_parent_indices: Option<&HashSet<usize>>,
) -> LpmOverrideLookup<'a> {
    if lf.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
        && lf.importers.is_empty()
    {
        return LpmOverrideLookup {
            known: false,
            entries_by_target: HashMap::new(),
            parent_versions_by_index: HashMap::new(),
        };
    }

    let mut lpm_overrides: HashMap<String, String> = HashMap::new();
    let mut npm_overrides: HashMap<String, String> = HashMap::new();
    let mut resolutions: HashMap<String, String> = HashMap::new();
    let mut pnpm_overrides: HashMap<String, String> = HashMap::new();
    if let Some(root_importer) = lf.importers.get(".") {
        for (k, v) in &root_importer.lpm_overrides {
            lpm_overrides.insert(k.clone(), v.clone());
        }
        for (k, v) in &root_importer.overrides {
            npm_overrides.insert(k.clone(), v.clone());
        }
        for (k, v) in &root_importer.resolutions {
            resolutions.insert(k.clone(), v.clone());
        }
        for (k, v) in &root_importer.pnpm_overrides {
            pnpm_overrides.insert(k.clone(), v.clone());
        }
    }
    let filtered_resolutions =
        crate::commands::install::filter_unsupported_yarn_resolutions(&resolutions, false);
    let effective_resolutions = filtered_resolutions.as_ref().unwrap_or(&resolutions);
    let filtered_pnpm_overrides =
        crate::commands::install::filter_unsupported_pnpm_overrides_for_context(
            &pnpm_overrides,
            false,
            true,
        );
    let effective_pnpm_overrides = filtered_pnpm_overrides.as_ref().unwrap_or(&pnpm_overrides);
    let Ok(parsed) = lpm_resolver::OverrideSet::parse_with_pnpm_overrides(
        &lpm_overrides,
        &npm_overrides,
        effective_resolutions,
        effective_pnpm_overrides,
    ) else {
        return LpmOverrideLookup {
            known: false,
            entries_by_target: HashMap::new(),
            parent_versions_by_index: HashMap::new(),
        };
    };

    let mut entries_by_target: HashMap<String, Vec<lpm_resolver::OverrideEntry>> = HashMap::new();
    let mut has_path_selectors = false;
    for entry in parsed.entries() {
        let selector_target = entry.selector.target_name();
        entries_by_target
            .entry(selector_target.to_owned())
            .or_default()
            .push(entry.clone());
        if let Some((alias_pkg, _)) = entry.target.as_alias()
            && alias_pkg != selector_target
        {
            entries_by_target
                .entry(alias_pkg.to_owned())
                .or_default()
                .push(entry.clone());
        }
        if matches!(entry.selector, lpm_resolver::OverrideSelector::Path { .. }) {
            has_path_selectors = true;
        }
    }

    let mut parent_versions_by_index: HashMap<
        usize,
        HashMap<&str, Vec<Option<lpm_resolver::NpmVersion>>>,
    > = HashMap::new();
    if has_path_selectors {
        let target_indices: HashSet<usize> = lf
            .packages
            .iter()
            .enumerate()
            .filter(|(_, pkg)| entries_by_target.contains_key(&pkg.name))
            .map(|(idx, _)| idx)
            .collect();
        if !target_indices.is_empty() {
            let index_by_instance: HashMap<_, usize> = lf
                .packages
                .iter()
                .enumerate()
                .filter(|(idx, _)| target_indices.contains(idx))
                .filter_map(|(idx, pkg)| pkg.instance_id.map(|id| (id, idx)))
                .collect();
            let needs_coord_fallback = lf.packages.iter().any(|p| {
                p.dependency_targets.is_empty()
                    && p.peer_targets.is_empty()
                    && !p.dependencies.is_empty()
            });
            let mut indices_by_coords: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
            if needs_coord_fallback {
                for &idx in &target_indices {
                    let pkg = &lf.packages[idx];
                    indices_by_coords
                        .entry((pkg.name.as_str(), pkg.version.as_str()))
                        .or_default()
                        .push(idx);
                }
            }
            for (parent_idx, pkg) in lf.packages.iter().enumerate() {
                if excluded_parent_indices.is_some_and(|excluded| excluded.contains(&parent_idx)) {
                    continue;
                }
                let mut parsed_parent_ver: Option<Option<lpm_resolver::NpmVersion>> = None;
                let mut record_parent = |child_idx: usize| {
                    let parsed_ver = parsed_parent_ver
                        .get_or_insert_with(|| lpm_resolver::NpmVersion::parse(&pkg.version).ok());
                    let versions = parent_versions_by_index
                        .entry(child_idx)
                        .or_default()
                        .entry(pkg.name.as_str())
                        .or_default();
                    if !versions.contains(parsed_ver) {
                        versions.push(parsed_ver.clone());
                    }
                };
                if !pkg.dependency_targets.is_empty() || !pkg.peer_targets.is_empty() {
                    for target_id in pkg
                        .dependency_targets
                        .values()
                        .chain(pkg.peer_targets.values())
                    {
                        if let Some(&child_idx) = index_by_instance.get(target_id) {
                            record_parent(child_idx);
                        }
                    }
                } else if needs_coord_fallback {
                    for dep_ref in &pkg.dependencies {
                        if let Some(at) = dep_ref.rfind('@')
                            && let Some(children) =
                                indices_by_coords.get(&(&dep_ref[..at], &dep_ref[at + 1..]))
                        {
                            for &child_idx in children {
                                record_parent(child_idx);
                            }
                        }
                    }
                }
            }
        }
    }

    LpmOverrideLookup {
        known: true,
        entries_by_target,
        parent_versions_by_index,
    }
}

impl LpmOverrideLookup<'_> {
    fn is_overridden(&self, pkg_index: usize, lp: &lpm_lockfile::LockedPackage) -> Option<bool> {
        if !self.known {
            return None;
        }
        let Some(entries) = self.entries_by_target.get(&lp.name) else {
            return Some(false);
        };
        let parsed_version = lpm_resolver::NpmVersion::parse(&lp.version).ok();
        let parents = self.parent_versions_by_index.get(&pkg_index);
        let mut saw_uncertain = false;

        let is_workspace_source = matches!(
            lp.source_kind(),
            Some(Ok(
                lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
            ))
        );
        for entry in entries {
            let target_matches = match &entry.target {
                lpm_resolver::OverrideTarget::PinnedVersion { version, .. } => {
                    parsed_version.as_ref() == Some(version)
                }
                lpm_resolver::OverrideTarget::WorkspaceVersion { version, .. }
                | lpm_resolver::OverrideTarget::LocalVersion { version, .. } => {
                    is_workspace_source && parsed_version.as_ref() == Some(version)
                }
                lpm_resolver::OverrideTarget::Range { range, .. } => {
                    parsed_version.as_ref().is_some_and(|v| range.satisfies(v))
                }
                lpm_resolver::OverrideTarget::Remove => false,
                lpm_resolver::OverrideTarget::Alias {
                    package, target, ..
                } => {
                    lp.name == *package
                        && match target.as_ref() {
                            lpm_resolver::OverrideTarget::PinnedVersion { version, .. } => {
                                parsed_version.as_ref() == Some(version)
                            }
                            lpm_resolver::OverrideTarget::WorkspaceVersion { version, .. }
                            | lpm_resolver::OverrideTarget::LocalVersion { version, .. } => {
                                is_workspace_source && parsed_version.as_ref() == Some(version)
                            }
                            lpm_resolver::OverrideTarget::Range { range, .. } => {
                                parsed_version.as_ref().is_some_and(|v| range.satisfies(v))
                            }
                            _ => false,
                        }
                }
            };
            if !target_matches {
                continue;
            }
            match &entry.selector {
                lpm_resolver::OverrideSelector::Name { .. } => return Some(true),
                lpm_resolver::OverrideSelector::NameRange { .. } => {
                    saw_uncertain = true;
                }
                lpm_resolver::OverrideSelector::Path {
                    parent,
                    parent_range,
                    range,
                    ..
                } => {
                    let parent_matched = parents
                        .and_then(|map| map.get(parent.as_str()))
                        .is_some_and(|versions| match parent_range {
                            None => !versions.is_empty(),
                            Some(pr) => versions
                                .iter()
                                .any(|ver| ver.as_ref().is_some_and(|v| pr.satisfies(v))),
                        });
                    if parent_matched {
                        if range.is_none() {
                            return Some(true);
                        }
                        saw_uncertain = true;
                    }
                }
            }
        }
        if saw_uncertain { None } else { Some(false) }
    }
}

fn build_inventory_facts(
    inv: &PackageInventory,
    is_lpm_project: bool,
    scopes: &[PackageScopeFacts],
) -> Vec<PackageInventoryFacts> {
    use crate::commands::audit::discovery::{Installation, ManagerKind, ScanMode};

    if inv.discovery.manager == ManagerKind::FallbackNodeModules || inv.discovery.is_yarn_pnp {
        return vec![
            PackageInventoryFacts {
                is_missing: None,
                is_platform_skipped: None,
            };
            inv.discovery.packages.len()
        ];
    }

    inv.discovery
        .packages
        .iter()
        .enumerate()
        .map(|(index, pkg)| {
            if is_lpm_project {
                let is_platform_skipped = if pkg.instance_id.is_none() {
                    None
                } else if !pkg.platform_skipped {
                    Some(false)
                } else {
                    match pkg.installed {
                        Some(Installation::Absent) => Some(true),
                        Some(Installation::Installed) => Some(false),
                        Some(Installation::Unknown) | None => None,
                    }
                };
                let is_missing = match is_platform_skipped {
                    Some(true) => Some(false),
                    None => None,
                    Some(false) => match pkg.installed {
                        Some(Installation::Absent) => {
                            let is_prod = scopes.get(index).and_then(|scope| scope.is_prod);
                            if pkg.is_optional || is_prod != Some(true) {
                                None
                            } else {
                                Some(true)
                            }
                        }
                        Some(Installation::Installed) => Some(false),
                        Some(Installation::Unknown) | None => None,
                    },
                };
                PackageInventoryFacts {
                    is_missing,
                    is_platform_skipped,
                }
            } else {
                if !crate::commands::audit::discovery::has_exact_install_path(
                    inv.discovery.manager,
                    pkg,
                ) {
                    return PackageInventoryFacts {
                        is_missing: None,
                        is_platform_skipped: None,
                    };
                }
                // For foreign lockfiles with exact recorded paths, `LocalMissing`
                // confirms absence only when the package is a required production
                // dependency; optional rows and managers without authoritative
                // prod/dev scope (e.g. pnpm v9) fail closed to `Unknown`.
                let is_missing = match pkg.scan_mode {
                    ScanMode::LocalMissing => {
                        let is_prod = scopes.get(index).and_then(|scope| scope.is_prod);
                        if pkg.is_optional || is_prod != Some(true) {
                            None
                        } else {
                            Some(true)
                        }
                    }
                    ScanMode::FullLocal | ScanMode::NotInstalled => Some(false),
                    ScanMode::OsvOnly | ScanMode::RegistryAndStore => None,
                };
                PackageInventoryFacts {
                    is_missing,
                    is_platform_skipped: None,
                }
            }
        })
        .collect()
}

#[derive(Clone)]
enum BaselineLockfileInput {
    Text(String),
    FilePath(PathBuf),
}

fn validate_git_ref_for_against(ref_spec: &str) -> Result<(), LpmError> {
    if ref_spec.is_empty() || ref_spec.len() > 256 {
        return Err(LpmError::Query(format!(
            "invalid `--against` reference '{ref_spec}': must be 1..=256 bytes"
        )));
    }
    if ref_spec.starts_with('-') {
        return Err(LpmError::Query(format!(
            "invalid `--against` git reference '{ref_spec}': references cannot start with '-'"
        )));
    }
    if ref_spec
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
    {
        return Err(LpmError::Query(format!(
            "invalid `--against` git reference '{ref_spec}': contains forbidden characters"
        )));
    }
    Ok(())
}

fn load_baseline_lockfile_input(
    discovery: &crate::commands::audit::discovery::DiscoveryResult,
    against: &str,
) -> Result<BaselineLockfileInput, LpmError> {
    use crate::commands::audit::discovery::ManagerKind;

    let raw_path = Path::new(against);
    let candidate = if raw_path.is_file() {
        Some(raw_path.to_path_buf())
    } else if raw_path.is_relative() {
        let under_project = discovery.project_root.join(raw_path);
        under_project.is_file().then_some(under_project)
    } else {
        None
    };

    if let Some(path) = candidate {
        if discovery.manager == ManagerKind::Bun
            && path.extension().is_some_and(|ext| ext == "lockb")
        {
            return Ok(BaselineLockfileInput::FilePath(path));
        }
        let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &path,
            MAX_BASELINE_LOCKFILE_BYTES,
        )?;
        return Ok(BaselineLockfileInput::Text(content));
    }

    validate_git_ref_for_against(against)?;
    let lockfile_path = discovery.lockfile_path.as_deref().ok_or_else(|| {
        LpmError::Query("`--against` requires a lockfile in the current project.".into())
    })?;
    if discovery.manager == ManagerKind::Bun
        && lockfile_path.extension().is_some_and(|ext| ext == "lockb")
    {
        return Err(LpmError::Query(
            "`--against <git-ref>` is not supported for binary `bun.lockb`; pass a file path instead."
                .into(),
        ));
    }
    let lockfile_dir = lockfile_path.parent().unwrap_or(&discovery.project_root);

    let toplevel_out = std::process::Command::new("git")
        .arg("-C")
        .arg(lockfile_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|error| {
            LpmError::Query(format!(
                "failed to invoke `git` for `--against {against}`: {error}"
            ))
        })?;
    if !toplevel_out.status.success() {
        return Err(LpmError::Query(format!(
            "`--against {against}` is neither a readable lockfile path nor inside a git repository"
        )));
    }
    let toplevel = PathBuf::from(String::from_utf8_lossy(&toplevel_out.stdout).trim());
    let canonical_top = toplevel.canonicalize().unwrap_or(toplevel);
    let canonical_lock = lockfile_path
        .canonicalize()
        .unwrap_or_else(|_| lockfile_path.to_path_buf());
    let rel_lock = canonical_lock.strip_prefix(&canonical_top).map_err(|_| {
        LpmError::Query(format!(
            "lockfile {} is outside git repository {}",
            lockfile_path.display(),
            canonical_top.display()
        ))
    })?;
    let rel_unix = rel_lock.to_string_lossy().replace('\\', "/");
    let git_object = format!("{against}:{rel_unix}");

    // `validate_git_ref_for_against` guarantees `against` does not start with
    // `-`, so `git_object` cannot be parsed as a git option flag. Resolve the
    // immutable object ID first so type, size, and content reads all target the
    // exact same blob without TOCTOU or unbounded buffering.
    let run_git_query = |args: &[&str]| -> Result<std::process::Output, LpmError> {
        std::process::Command::new("git")
            .arg("-C")
            .arg(&canonical_top)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| {
                LpmError::Query(format!(
                    "failed to invoke `git` for `--against {against}`: {error}"
                ))
            })
    };
    let git_error = |stderr: &[u8]| -> LpmError {
        let stderr = String::from_utf8_lossy(stderr);
        let detail = stderr.trim();
        LpmError::Query(format!(
            "cannot read baseline lockfile `{git_object}` via git: {}",
            if detail.is_empty() {
                "unknown git error"
            } else {
                detail
            }
        ))
    };

    let oid_out = run_git_query(&["rev-parse", "--verify", &git_object])?;
    if !oid_out.status.success() {
        return Err(git_error(&oid_out.stderr));
    }
    let oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_string();
    if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LpmError::Query(format!(
            "cannot read baseline lockfile `{git_object}` via git: unexpected object id"
        )));
    }

    let type_out = run_git_query(&["cat-file", "-t", &oid])?;
    if !type_out.status.success() {
        return Err(git_error(&type_out.stderr));
    }
    let object_type = String::from_utf8_lossy(&type_out.stdout);
    if object_type.trim() != "blob" {
        return Err(LpmError::Query(format!(
            "baseline lockfile `{git_object}` is a git {}, not a file blob",
            object_type.trim()
        )));
    }

    let size_out = run_git_query(&["cat-file", "-s", &oid])?;
    if !size_out.status.success() {
        return Err(git_error(&size_out.stderr));
    }
    let size_bytes: u64 = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .map_err(|_| {
            LpmError::Query(format!(
                "cannot determine baseline lockfile size for `{git_object}`"
            ))
        })?;
    if size_bytes > MAX_BASELINE_LOCKFILE_BYTES {
        return Err(LpmError::Query(format!(
            "baseline lockfile at `{git_object}` exceeds the {MAX_BASELINE_LOCKFILE_BYTES}-byte safety limit"
        )));
    }

    let blob_out = run_git_query(&["cat-file", "blob", &oid])?;
    if !blob_out.status.success() {
        return Err(git_error(&blob_out.stderr));
    }
    if blob_out.stdout.len() as u64 > MAX_BASELINE_LOCKFILE_BYTES {
        return Err(LpmError::Query(format!(
            "baseline lockfile at `{git_object}` exceeds the {MAX_BASELINE_LOCKFILE_BYTES}-byte safety limit"
        )));
    }
    let content = String::from_utf8(blob_out.stdout).map_err(|_| {
        LpmError::Query(format!(
            "baseline lockfile `{git_object}` is not valid UTF-8"
        ))
    })?;
    Ok(BaselineLockfileInput::Text(content))
}

type BorrowedProvenanceFingerprint<'a> = (Option<&'a str>, &'a str, &'a str);

fn lpm_provenance_fingerprint_map(
    lf: &lpm_lockfile::Lockfile,
) -> HashMap<(&str, &str, &str), BorrowedProvenanceFingerprint<'_>> {
    let mut map = HashMap::new();
    if lf.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PROVENANCE
        || lf.provenance.is_empty()
    {
        return map;
    }
    for (key, evidence) in &lf.provenance {
        if let Some((coord, source_id)) = key.rsplit_once('#')
            && let Some((name, ver)) = coord.rsplit_once('@')
        {
            map.insert(
                (name, ver, source_id),
                (
                    evidence.snapshot.publisher.as_deref(),
                    evidence.subject_sha512.as_str(),
                    evidence.bundle_sha256.as_str(),
                ),
            );
        }
    }
    map
}

fn lpm_package_uses_targets(lp: &lpm_lockfile::LockedPackage) -> bool {
    !lp.dependency_targets.is_empty() || !lp.peer_targets.is_empty()
}

fn lpm_package_dep_tuples<'a>(
    lp: &'a lpm_lockfile::LockedPackage,
    by_instance: &HashMap<lpm_common::PackageInstanceId, &'a lpm_lockfile::LockedPackage>,
    include_aliases: bool,
) -> Option<Vec<DepEdgeTuple<'a>>> {
    let mut edges = Vec::new();
    if lpm_package_uses_targets(lp) {
        edges.reserve(lp.dependency_targets.len() + lp.peer_targets.len());
        for (local, id) in lp.dependency_targets.iter().chain(lp.peer_targets.iter()) {
            let target = by_instance.get(id)?;
            let alias = if include_aliases { local.as_str() } else { "" };
            edges.push((alias, target.name.as_str(), target.version.as_str()));
        }
    } else {
        let alias_map: HashMap<&str, &str> = if lp.alias_dependencies.is_empty() {
            HashMap::new()
        } else {
            lp.alias_dependencies
                .iter()
                .map(|pair| (pair[0].as_str(), pair[1].as_str()))
                .collect()
        };
        edges.reserve(lp.dependencies.len() + lp.peer_edges.len().max(lp.peers.len()));
        for dep in &lp.dependencies {
            let (local_name, version) = match dep.rfind('@') {
                Some(at) => (&dep[..at], &dep[at + 1..]),
                None => (dep.as_str(), ""),
            };
            let canonical_name = alias_map.get(local_name).copied().unwrap_or(local_name);
            edges.push(("", canonical_name, version));
        }
        if !lp.peer_edges.is_empty() {
            for peer in &lp.peer_edges {
                edges.push(("", peer.target_name.as_str(), peer.target_version.as_str()));
            }
        } else {
            for peer in &lp.peers {
                let (peer_name, version) = match peer.rfind('@') {
                    Some(at) => (&peer[..at], &peer[at + 1..]),
                    None => (peer.as_str(), ""),
                };
                edges.push(("", peer_name, version));
            }
        }
    }
    edges.sort_unstable();
    edges.dedup();
    Some(edges)
}

fn foreign_package_dep_tuples(deps: &[(String, String)]) -> Vec<(&str, &str)> {
    let mut edges: Vec<(&str, &str)> = deps.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    edges.sort_unstable();
    edges.dedup();
    edges
}

fn compare_optional_str_single(
    current: Option<&str>,
    baseline: Option<&str>,
    missing_is_unknown: bool,
) -> Option<bool> {
    if missing_is_unknown {
        let cur = current?;
        let base = baseline?;
        Some(cur != base)
    } else {
        Some(current != baseline)
    }
}

fn compare_field_across_candidates<T: PartialEq>(
    current: T,
    mut candidates: impl Iterator<Item = Option<T>>,
) -> Option<bool> {
    let first = candidates.next()??;
    for next in candidates {
        let next_val = next?;
        if next_val != first {
            return None;
        }
    }
    Some(current != first)
}

fn kleene_or_fields(fields: &[Option<bool>]) -> Option<bool> {
    let mut saw_unknown = false;
    for &field in fields {
        match field {
            Some(true) => return Some(true),
            Some(false) => {}
            None => saw_unknown = true,
        }
    }
    if saw_unknown { None } else { Some(false) }
}

fn resolve_lpm_importer_key(project_root: &Path, lockfile_dir: &Path) -> Result<String, LpmError> {
    let canonical_project = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let canonical_lockfile_dir = lockfile_dir
        .canonicalize()
        .unwrap_or_else(|_| lockfile_dir.to_path_buf());
    let rel = canonical_project
        .strip_prefix(&canonical_lockfile_dir)
        .map_err(|_| {
            LpmError::Query(format!(
                "project root {} is outside lockfile directory {}",
                project_root.display(),
                lockfile_dir.display()
            ))
        })?;
    let rel_str = rel.to_str().ok_or_else(|| {
        LpmError::Query(format!(
            "project root path relative to {} is not valid UTF-8",
            lockfile_dir.display()
        ))
    })?;
    Ok(if rel_str.is_empty() {
        ".".to_owned()
    } else {
        rel_str.replace('\\', "/")
    })
}

fn provenance_for_locked<'a>(
    lp: &lpm_lockfile::LockedPackage,
    prov_map: &HashMap<(&str, &str, &str), BorrowedProvenanceFingerprint<'a>>,
    cache: &mut HashMap<String, String>,
) -> Option<BorrowedProvenanceFingerprint<'a>> {
    if prov_map.is_empty() {
        return None;
    }
    let key_str = lp.source.as_deref().unwrap_or("");
    let source_id = if let Some(cached) = cache.get(key_str) {
        cached.as_str()
    } else {
        let computed = lp.package_key().source_id;
        cache.entry(key_str.to_owned()).or_insert(computed).as_str()
    };
    prov_map
        .get(&(lp.name.as_str(), lp.version.as_str(), source_id))
        .copied()
}

type DepEdgeTuple<'a> = (&'a str, &'a str, &'a str);

enum ParsedBaselineLockfile {
    Lpm(Box<lpm_lockfile::Lockfile>),
    Foreign(Vec<lpm_migrate::MigratedPackage>),
}

fn parse_baseline_lockfile(
    discovery: &crate::commands::audit::discovery::DiscoveryResult,
    against: &str,
    input: BaselineLockfileInput,
) -> Result<ParsedBaselineLockfile, LpmError> {
    use crate::commands::audit::discovery::ManagerKind;

    if discovery.manager == ManagerKind::Lpm {
        let BaselineLockfileInput::Text(baseline_text) = input else {
            return Err(LpmError::Query(
                "expected UTF-8 `lpm.lock` baseline for `--against`.".into(),
            ));
        };
        let parsed_validated =
            lpm_lockfile::ValidatedLockfile::from_toml(&baseline_text).map_err(|error| {
                LpmError::Query(format!(
                    "failed to parse baseline `lpm.lock` from `--against {against}`: {error}"
                ))
            })?;
        let parsed_baseline = parsed_validated.as_lockfile();

        let lockfile_dir = discovery
            .lockfile_path
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&discovery.project_root);
        let importer_key = resolve_lpm_importer_key(&discovery.project_root, lockfile_dir)?;
        let has_root_importer = parsed_baseline.importers.contains_key(".");

        let mut baseline_lf = if parsed_baseline.has_workspace_projections() {
            if importer_key == "." {
                let importer_set = lpm_lockfile::ImporterSet::from_validated(
                    lockfile_dir.join(lpm_lockfile::LOCKFILE_NAME),
                    importer_key.clone(),
                    parsed_validated.clone(),
                    lpm_lockfile::ImporterScope::SelectedOrAllAtRoot,
                );
                let mut merged = importer_set.merge().map_err(|error| {
                    LpmError::Query(format!(
                        "failed to merge baseline workspace lockfile from `--against {against}`: {error}"
                    ))
                })?;
                merged.members.clear();
                std::sync::Arc::unwrap_or_clone(merged.lockfile)
            } else if parsed_baseline.importers.contains_key(&importer_key) {
                parsed_validated
                    .project_importer(&importer_key)
                    .map_err(|error| {
                        LpmError::Query(format!(
                            "failed to project baseline importer '{importer_key}': {error}"
                        ))
                    })?
            } else {
                lpm_lockfile::Lockfile {
                    metadata: parsed_baseline.metadata.clone(),
                    ..Default::default()
                }
            }
        } else if !parsed_baseline.importers.is_empty() {
            if parsed_baseline.importers.contains_key(&importer_key) {
                parsed_validated
                    .project_importer(&importer_key)
                    .map_err(|error| {
                        LpmError::Query(format!(
                            "failed to project baseline importer '{importer_key}': {error}"
                        ))
                    })?
            } else {
                lpm_lockfile::Lockfile {
                    metadata: parsed_baseline.metadata.clone(),
                    ..Default::default()
                }
            }
        } else if importer_key != "." {
            return Err(LpmError::Query(format!(
                "baseline `lpm.lock` from `--against {against}` has no workspace importer projections for '{importer_key}'"
            )));
        } else {
            return Ok(ParsedBaselineLockfile::Lpm(Box::new(
                parsed_baseline.clone(),
            )));
        };

        // Mirror workspace-root augmentation performed on the current graph when
        // `:workspace-root` is queried from a workspace member, preserving
        // distinct `instance_id`s at identical coordinates.
        if discovery.workspace_root.is_some() && importer_key != "." && has_root_importer {
            let root_proj = parsed_baseline.project_importer(".").map_err(|error| {
                LpmError::Query(format!(
                    "failed to project baseline workspace root importer: {error}"
                ))
            })?;
            let existing_ids: HashSet<_> = baseline_lf
                .packages
                .iter()
                .filter_map(|p| p.instance_id)
                .collect();
            let existing_legacy: HashSet<_> = baseline_lf
                .packages
                .iter()
                .filter(|p| p.instance_id.is_none())
                .map(|p| (p.name.clone(), p.version.clone(), p.source.clone()))
                .collect();
            for row in root_proj.packages {
                let already_present = match row.instance_id {
                    Some(id) => existing_ids.contains(&id),
                    None => existing_legacy.contains(&(
                        row.name.clone(),
                        row.version.clone(),
                        row.source.clone(),
                    )),
                };
                if !already_present {
                    baseline_lf.packages.push(row);
                }
            }
            for (k, v) in root_proj.patches {
                baseline_lf.patches.entry(k).or_insert(v);
            }
            for (k, v) in root_proj.provenance {
                baseline_lf.provenance.entry(k).or_insert(v);
            }
        }

        return Ok(ParsedBaselineLockfile::Lpm(Box::new(baseline_lf)));
    }

    let baseline_migrated: Vec<lpm_migrate::MigratedPackage> = match (discovery.manager, input) {
        (ManagerKind::Npm, BaselineLockfileInput::Text(text)) => {
            lpm_migrate::npm::parse_snapshot_for_inventory(&text)
                .map_err(|e| {
                    LpmError::Query(format!(
                        "failed to parse baseline npm lockfile from `--against {against}`: {e}"
                    ))
                })?
                .packages
        }
        (ManagerKind::Pnpm, BaselineLockfileInput::Text(text)) => {
            lpm_migrate::pnpm::parse_str(&text).map_err(|e| {
                LpmError::Query(format!(
                    "failed to parse baseline pnpm lockfile from `--against {against}`: {e}"
                ))
            })?
        }
        (ManagerKind::Yarn, BaselineLockfileInput::Text(text)) => {
            lpm_migrate::yarn::parse_str(&text).map_err(|e| {
                LpmError::Query(format!(
                    "failed to parse baseline yarn lockfile from `--against {against}`: {e}"
                ))
            })?
        }
        (ManagerKind::Bun, BaselineLockfileInput::Text(text)) => {
            lpm_migrate::bun::parse_json_str(&text).map_err(|e| {
                LpmError::Query(format!(
                    "failed to parse baseline bun lockfile from `--against {against}`: {e}"
                ))
            })?
        }
        (ManagerKind::Bun, BaselineLockfileInput::FilePath(path)) => {
            lpm_migrate::bun::parse_selected(&path).map_err(|e| {
                LpmError::Query(format!(
                    "failed to parse baseline bun lockfile from `--against {against}`: {e}"
                ))
            })?
        }
        _ => {
            return Err(LpmError::Query(
                "`--against` requires a lockfile in the current project.".into(),
            ));
        }
    };
    Ok(ParsedBaselineLockfile::Foreign(baseline_migrated))
}

fn load_diff_facts(
    inv: &PackageInventory,
    is_lpm_project: bool,
    parsed_baseline: &ParsedBaselineLockfile,
    fields: DiffFieldRequirements,
    pre_retain_lpm_lockfile: Option<&lpm_lockfile::Lockfile>,
) -> Result<Vec<PackageDiffFacts>, LpmError> {
    use crate::commands::audit::discovery::ManagerKind;

    if is_lpm_project {
        let current_lf = inv.discovery.retained_lpm_lockfile().ok_or_else(|| {
            LpmError::Query("current LPM lockfile could not be retained for diffing.".into())
        })?;
        let full_current_lf = pre_retain_lpm_lockfile.unwrap_or(current_lf);
        let ParsedBaselineLockfile::Lpm(baseline_lf) = parsed_baseline else {
            return Err(LpmError::Query(
                "expected `lpm.lock` baseline for LPM project diff.".into(),
            ));
        };
        let baseline_lf = baseline_lf.as_ref();

        // Fast path for `:added`-only selectors: only check baseline name membership.
        if fields.added && !fields.needs_change_fields() {
            let baseline_names: HashSet<&str> = baseline_lf
                .packages
                .iter()
                .map(|bp| bp.name.as_str())
                .collect();
            return Ok(inv
                .discovery
                .packages
                .iter()
                .map(|pkg| PackageDiffFacts {
                    is_added: Some(!baseline_names.contains(pkg.name.as_str())),
                    ..Default::default()
                })
                .collect());
        }

        let need_provenance = fields.provenance || fields.any_changed;
        let need_patch = fields.patch || fields.any_changed;
        let need_deps = fields.dependencies || fields.any_changed;

        let compare_provenance = need_provenance
            && baseline_lf.metadata.lockfile_version
                >= lpm_lockfile::LOCKFILE_VERSION_WITH_PROVENANCE
            && current_lf.metadata.lockfile_version
                >= lpm_lockfile::LOCKFILE_VERSION_WITH_PROVENANCE;
        let has_any_provenance = compare_provenance
            && (!baseline_lf.provenance.is_empty() || !current_lf.provenance.is_empty());

        let baseline_by_instance: HashMap<_, &lpm_lockfile::LockedPackage> = baseline_lf
            .packages
            .iter()
            .filter_map(|p| p.instance_id.map(|id| (id, p)))
            .collect();
        let current_by_instance: HashMap<_, &lpm_lockfile::LockedPackage> = if need_deps {
            full_current_lf
                .packages
                .iter()
                .filter_map(|p| p.instance_id.map(|id| (id, p)))
                .collect()
        } else {
            HashMap::new()
        };

        let baseline_prov = if has_any_provenance {
            lpm_provenance_fingerprint_map(baseline_lf)
        } else {
            HashMap::new()
        };
        let current_prov = if has_any_provenance {
            lpm_provenance_fingerprint_map(current_lf)
        } else {
            HashMap::new()
        };
        let mut source_id_cache: HashMap<String, String> = HashMap::new();
        let parsed_baseline_patches: Vec<(
            String,
            crate::patch_engine::ParsedPatchKey,
            &lpm_lockfile::LockfilePatch,
        )> = if need_patch && !baseline_lf.patches.is_empty() {
            baseline_lf
                .patches
                .iter()
                .map(|(k, v)| {
                    let parsed = crate::patch_engine::parse_persisted_patch_key(k)?;
                    Ok((k.clone(), parsed, v))
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        } else {
            Vec::new()
        };
        let baseline_patch_index = crate::patch_engine::PatchIndex::build(&parsed_baseline_patches);

        let mut baseline_by_name: HashMap<&str, Vec<(usize, &lpm_lockfile::LockedPackage)>> =
            HashMap::with_capacity(baseline_lf.packages.len());
        for (bp_idx, bp) in baseline_lf.packages.iter().enumerate() {
            baseline_by_name
                .entry(bp.name.as_str())
                .or_default()
                .push((bp_idx, bp));
        }

        let mut baseline_patch_by_coords: HashMap<(&str, &str), &str> = HashMap::new();
        if !baseline_patch_index.is_empty() {
            for bp in &baseline_lf.packages {
                let coords = (bp.name.as_str(), bp.version.as_str());
                if baseline_patch_by_coords.contains_key(&coords) {
                    continue;
                }
                if let Some((_, _, record)) = baseline_patch_index.resolve(&bp.name, &bp.version)? {
                    baseline_patch_by_coords.insert(coords, record.sha256.as_str());
                }
            }
        }

        let baseline_patch_for = |bp: &lpm_lockfile::LockedPackage| -> Option<&str> {
            baseline_patch_by_coords
                .get(&(bp.name.as_str(), bp.version.as_str()))
                .copied()
        };

        let mut base_dep_cache: HashMap<(usize, bool), Option<Vec<DepEdgeTuple<'_>>>> =
            HashMap::new();

        return Ok(inv
            .discovery
            .packages
            .iter()
            .zip(&current_lf.packages)
            .map(|(pkg, lp)| {
                let Some(baseline_entries) = baseline_by_name.get(pkg.name.as_str()) else {
                    return PackageDiffFacts {
                        is_added: Some(true),
                        any_changed: Some(false),
                        version_changed: Some(false),
                        integrity_changed: Some(false),
                        provenance_changed: Some(false),
                        source_changed: Some(false),
                        patch_changed: Some(false),
                        dependencies_changed: Some(false),
                    };
                };

                let compare_single_row = |bp: &lpm_lockfile::LockedPackage,
                                          cache: &mut HashMap<String, String>|
                 -> PackageDiffFacts {
                    let same_ver = bp.version == lp.version;
                    let ver_c = Some(!same_ver);
                    // `:changed(integrity)` is a same-version tamper signal; version bumps
                    // naturally change the tarball hash and match `:changed(version)`.
                    let int_c = if same_ver {
                        compare_optional_str_single(
                            lp.integrity.as_deref(),
                            bp.integrity.as_deref(),
                            false,
                        )
                    } else {
                        Some(false)
                    };
                    let src_c = compare_optional_str_single(
                        lp.source.as_deref(),
                        bp.source.as_deref(),
                        false,
                    );
                    let pat_c = if need_patch {
                        compare_optional_str_single(
                            pkg.patch_sha256.as_deref(),
                            baseline_patch_for(bp),
                            false,
                        )
                    } else {
                        None
                    };
                    let prov_c = if compare_provenance {
                        let cur_p = provenance_for_locked(lp, &current_prov, cache);
                        let base_p = provenance_for_locked(bp, &baseline_prov, cache);
                        Some(cur_p != base_p)
                    } else {
                        None
                    };
                    let cheaper_changed = kleene_or_fields(&[ver_c, int_c, src_c, pat_c, prov_c]);
                    let dep_c = if fields.dependencies
                        || (fields.any_changed && cheaper_changed != Some(true))
                    {
                        let use_aliases =
                            lpm_package_uses_targets(lp) && lpm_package_uses_targets(bp);
                        match (
                            lpm_package_dep_tuples(lp, &current_by_instance, use_aliases),
                            lpm_package_dep_tuples(bp, &baseline_by_instance, use_aliases),
                        ) {
                            (Some(cur_deps), Some(base_deps)) => Some(cur_deps != base_deps),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let any_c = if fields.any_changed {
                        kleene_or_fields(&[ver_c, int_c, prov_c, src_c, pat_c, dep_c])
                    } else {
                        None
                    };
                    PackageDiffFacts {
                        is_added: Some(false),
                        any_changed: any_c,
                        version_changed: ver_c,
                        integrity_changed: int_c,
                        provenance_changed: prov_c,
                        source_changed: src_c,
                        patch_changed: pat_c,
                        dependencies_changed: dep_c,
                    }
                };

                // 1. Fast path: exact `instance_id` match or single baseline entry (zero Vec alloc).
                if let Some(bp) = lp
                    .instance_id
                    .and_then(|id| baseline_by_instance.get(&id).copied())
                    .filter(|bp| bp.name == lp.name)
                {
                    return compare_single_row(bp, &mut source_id_cache);
                }
                if baseline_entries.len() == 1 {
                    return compare_single_row(baseline_entries[0].1, &mut source_id_cache);
                }

                let same_version: Vec<(usize, &lpm_lockfile::LockedPackage)> = baseline_entries
                    .iter()
                    .copied()
                    .filter(|(_, bp)| bp.version == lp.version)
                    .collect();
                if same_version.len() == 1 {
                    return compare_single_row(same_version[0].1, &mut source_id_cache);
                }

                let (version_changed, candidates): (
                    Option<bool>,
                    &[(usize, &lpm_lockfile::LockedPackage)],
                ) = if !same_version.is_empty() {
                    (Some(false), same_version.as_slice())
                } else {
                    (Some(true), baseline_entries.as_slice())
                };

                // Multiple candidate baseline rows (no exact `instance_id` match).
                // First check if ANY single candidate matches all fields simultaneously.
                let use_aliases = lpm_package_uses_targets(lp)
                    && candidates
                        .iter()
                        .all(|(_, bp)| lpm_package_uses_targets(bp));
                let mut cur_deps_lazy: Option<Option<Vec<DepEdgeTuple<'_>>>> = None;
                let cur_prov = if compare_provenance {
                    Some(provenance_for_locked(
                        lp,
                        &current_prov,
                        &mut source_id_cache,
                    ))
                } else {
                    None
                };
                if version_changed == Some(false) {
                    let cur_deps = if need_deps {
                        Some(
                            cur_deps_lazy
                                .get_or_insert_with(|| {
                                    lpm_package_dep_tuples(lp, &current_by_instance, use_aliases)
                                })
                                .as_ref(),
                        )
                    } else {
                        None
                    };
                    let exact_row_match = candidates.iter().any(|&(bp_idx, bp)| {
                        bp.integrity.as_deref() == lp.integrity.as_deref()
                            && bp.source.as_deref() == lp.source.as_deref()
                            && (!need_patch
                                || baseline_patch_for(bp) == pkg.patch_sha256.as_deref())
                            && (!compare_provenance
                                || Some(provenance_for_locked(
                                    bp,
                                    &baseline_prov,
                                    &mut source_id_cache,
                                )) == cur_prov)
                            && match cur_deps {
                                None => true,
                                Some(None) => false,
                                Some(Some(cd)) => {
                                    let base_deps = base_dep_cache
                                        .entry((bp_idx, use_aliases))
                                        .or_insert_with(|| {
                                            lpm_package_dep_tuples(
                                                bp,
                                                &baseline_by_instance,
                                                use_aliases,
                                            )
                                        });
                                    base_deps.as_ref().is_some_and(|bd| cd == bd)
                                }
                            }
                    });
                    if exact_row_match {
                        return PackageDiffFacts {
                            is_added: Some(false),
                            any_changed: Some(false),
                            version_changed: Some(false),
                            integrity_changed: Some(false),
                            provenance_changed: compare_provenance.then_some(false),
                            source_changed: Some(false),
                            patch_changed: need_patch.then_some(false),
                            dependencies_changed: need_deps.then_some(false),
                        };
                    }
                }

                let integrity_changed = if version_changed == Some(true) {
                    Some(false)
                } else {
                    compare_field_across_candidates(
                        lp.integrity.as_deref(),
                        candidates
                            .iter()
                            .map(|(_, bp)| Some(bp.integrity.as_deref())),
                    )
                };
                let source_changed = compare_field_across_candidates(
                    lp.source.as_deref(),
                    candidates.iter().map(|(_, bp)| Some(bp.source.as_deref())),
                );
                let patch_changed = if need_patch {
                    compare_field_across_candidates(
                        pkg.patch_sha256.as_deref(),
                        candidates
                            .iter()
                            .map(|(_, bp)| Some(baseline_patch_for(bp))),
                    )
                } else {
                    None
                };
                let provenance_changed = if compare_provenance {
                    let cur_p = cur_prov.unwrap_or(None);
                    let base_vals: Vec<_> = candidates
                        .iter()
                        .map(|(_, bp)| {
                            Some(provenance_for_locked(
                                bp,
                                &baseline_prov,
                                &mut source_id_cache,
                            ))
                        })
                        .collect();
                    compare_field_across_candidates(cur_p, base_vals.into_iter())
                } else {
                    None
                };
                let dependencies_changed = if need_deps {
                    let cur_deps = cur_deps_lazy
                        .get_or_insert_with(|| {
                            lpm_package_dep_tuples(lp, &current_by_instance, use_aliases)
                        })
                        .as_ref();
                    if let Some(cur_deps) = cur_deps {
                        for &(bp_idx, bp) in candidates {
                            base_dep_cache
                                .entry((bp_idx, use_aliases))
                                .or_insert_with(|| {
                                    lpm_package_dep_tuples(bp, &baseline_by_instance, use_aliases)
                                });
                        }
                        let mut iter = candidates
                            .iter()
                            .map(|&(bp_idx, _)| base_dep_cache[&(bp_idx, use_aliases)].as_ref());
                        match iter.next() {
                            Some(Some(first)) => {
                                if iter.all(|other| other == Some(first)) {
                                    Some(cur_deps != first)
                                } else {
                                    None
                                }
                            }
                            Some(None) => None,
                            None => Some(false),
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let any_changed = if fields.any_changed {
                    kleene_or_fields(&[
                        version_changed,
                        integrity_changed,
                        provenance_changed,
                        source_changed,
                        patch_changed,
                        dependencies_changed,
                    ])
                } else {
                    None
                };
                PackageDiffFacts {
                    is_added: Some(false),
                    any_changed,
                    version_changed,
                    integrity_changed,
                    provenance_changed,
                    source_changed,
                    patch_changed,
                    dependencies_changed,
                }
            })
            .collect());
    }

    let ParsedBaselineLockfile::Foreign(baseline_migrated) = parsed_baseline else {
        return Err(LpmError::Query(
            "expected foreign lockfile baseline for non-LPM project diff.".into(),
        ));
    };

    if fields.added && !fields.needs_change_fields() {
        let baseline_names: HashSet<&str> = baseline_migrated
            .iter()
            .map(|bp| bp.name.as_str())
            .collect();
        return Ok(inv
            .discovery
            .packages
            .iter()
            .map(|pkg| PackageDiffFacts {
                is_added: Some(!baseline_names.contains(pkg.name.as_str())),
                ..Default::default()
            })
            .collect());
    }

    let need_deps = fields.dependencies || fields.any_changed;
    let use_exact_lockfile_keys =
        matches!(inv.discovery.manager, ManagerKind::Npm | ManagerKind::Pnpm);
    let mut baseline_by_key: HashMap<&str, Option<usize>> = if use_exact_lockfile_keys {
        HashMap::with_capacity(baseline_migrated.len())
    } else {
        HashMap::new()
    };
    let mut baseline_by_name: HashMap<&str, Vec<(usize, &lpm_migrate::MigratedPackage)>> =
        HashMap::with_capacity(baseline_migrated.len());
    for (bp_idx, bp) in baseline_migrated.iter().enumerate() {
        if use_exact_lockfile_keys && let Some(key) = bp.lockfile_key.as_deref() {
            baseline_by_key
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(bp_idx));
        }
        baseline_by_name
            .entry(bp.name.as_str())
            .or_default()
            .push((bp_idx, bp));
    }

    let mut base_dep_cache: HashMap<usize, Vec<(&str, &str)>> = HashMap::new();

    Ok(inv
        .discovery
        .packages
        .iter()
        .enumerate()
        .map(|(pkg_index, pkg)| {
            let Some(baseline_entries) = baseline_by_name.get(pkg.name.as_str()) else {
                return PackageDiffFacts {
                    is_added: Some(true),
                    any_changed: Some(false),
                    version_changed: Some(false),
                    integrity_changed: Some(false),
                    provenance_changed: None,
                    source_changed: Some(false),
                    patch_changed: None,
                    dependencies_changed: Some(false),
                };
            };

            let compare_single_foreign = |bp: &lpm_migrate::MigratedPackage| -> PackageDiffFacts {
                let same_ver = bp.version == pkg.version;
                let version_changed = Some(!same_ver);
                let integrity_changed = if same_ver {
                    compare_optional_str_single(
                        pkg.integrity.as_deref(),
                        bp.integrity.as_deref(),
                        true,
                    )
                } else {
                    Some(false)
                };
                let source_changed = compare_optional_str_single(
                    pkg.resolved_url.as_deref(),
                    bp.resolved.as_deref(),
                    true,
                );
                let cheaper =
                    kleene_or_fields(&[version_changed, integrity_changed, source_changed]);
                let dependencies_changed =
                    if fields.dependencies || (fields.any_changed && cheaper != Some(true)) {
                        let cur_deps = foreign_package_dep_tuples(&pkg.dependencies);
                        let base_deps = foreign_package_dep_tuples(&bp.dependencies);
                        Some(cur_deps != base_deps)
                    } else {
                        None
                    };
                let any_changed = if fields.any_changed {
                    kleene_or_fields(&[
                        version_changed,
                        integrity_changed,
                        source_changed,
                        dependencies_changed,
                    ])
                } else {
                    None
                };
                PackageDiffFacts {
                    is_added: Some(false),
                    any_changed,
                    version_changed,
                    integrity_changed,
                    provenance_changed: None,
                    source_changed,
                    patch_changed: None,
                    dependencies_changed,
                }
            };

            // 1. Prefer exact npm lockfile path or pnpm snapshot key before
            // falling back to name/version correlation.
            let exact_key = match inv.discovery.manager {
                ManagerKind::Npm => Some(pkg.path.as_str()),
                ManagerKind::Pnpm => inv
                    .discovery
                    .pnpm_snapshot_keys
                    .get(pkg_index)
                    .and_then(Option::as_deref),
                _ => None,
            };
            if let Some(key) = exact_key
                && let Some(&Some(bp_idx)) = baseline_by_key.get(key)
            {
                let bp = &baseline_migrated[bp_idx];
                if bp.name == pkg.name {
                    return compare_single_foreign(bp);
                }
            }
            if baseline_entries.len() == 1 {
                return compare_single_foreign(baseline_entries[0].1);
            }

            let same_version: Vec<(usize, &lpm_migrate::MigratedPackage)> = baseline_entries
                .iter()
                .copied()
                .filter(|(_, bp)| bp.version == pkg.version)
                .collect();
            if same_version.len() == 1 {
                return compare_single_foreign(same_version[0].1);
            }

            let (version_changed, candidates): (
                Option<bool>,
                &[(usize, &lpm_migrate::MigratedPackage)],
            ) = if !same_version.is_empty() {
                (Some(false), same_version.as_slice())
            } else {
                (Some(true), baseline_entries.as_slice())
            };

            let cur_deps_opt = need_deps.then(|| foreign_package_dep_tuples(&pkg.dependencies));
            if version_changed == Some(false) {
                let exact_row_match = candidates.iter().any(|&(bp_idx, bp)| {
                    pkg.integrity.is_some()
                        && bp.integrity.as_deref() == pkg.integrity.as_deref()
                        && pkg.resolved_url.is_some()
                        && bp.resolved.as_deref() == pkg.resolved_url.as_deref()
                        && cur_deps_opt.as_ref().is_none_or(|cd| {
                            let base_deps = base_dep_cache
                                .entry(bp_idx)
                                .or_insert_with(|| foreign_package_dep_tuples(&bp.dependencies));
                            *cd == *base_deps
                        })
                });
                if exact_row_match {
                    return PackageDiffFacts {
                        is_added: Some(false),
                        any_changed: Some(false),
                        version_changed: Some(false),
                        integrity_changed: Some(false),
                        provenance_changed: None,
                        source_changed: Some(false),
                        patch_changed: None,
                        dependencies_changed: need_deps.then_some(false),
                    };
                }
            }

            let integrity_changed = if version_changed == Some(true) {
                Some(false)
            } else {
                pkg.integrity.as_deref().and_then(|cur| {
                    compare_field_across_candidates(
                        cur,
                        candidates.iter().map(|(_, bp)| bp.integrity.as_deref()),
                    )
                })
            };
            let source_changed = pkg.resolved_url.as_deref().and_then(|cur| {
                compare_field_across_candidates(
                    cur,
                    candidates.iter().map(|(_, bp)| bp.resolved.as_deref()),
                )
            });
            let dependencies_changed = if let Some(cur_deps) = cur_deps_opt.as_ref() {
                for &(bp_idx, bp) in candidates {
                    base_dep_cache
                        .entry(bp_idx)
                        .or_insert_with(|| foreign_package_dep_tuples(&bp.dependencies));
                }
                let mut iter = candidates
                    .iter()
                    .map(|&(bp_idx, _)| &base_dep_cache[&bp_idx]);
                match iter.next() {
                    Some(first) => {
                        if iter.all(|other| other == first) {
                            Some(*cur_deps != *first)
                        } else {
                            None
                        }
                    }
                    None => Some(false),
                }
            } else {
                None
            };
            let any_changed = if fields.any_changed {
                kleene_or_fields(&[
                    version_changed,
                    integrity_changed,
                    source_changed,
                    dependencies_changed,
                ])
            } else {
                None
            };
            PackageDiffFacts {
                is_added: Some(false),
                any_changed,
                version_changed,
                integrity_changed,
                provenance_changed: None,
                source_changed,
                patch_changed: None,
                dependencies_changed,
            }
        })
        .collect())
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
    skill_names: Vec<Option<Vec<String>>>,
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
        self.skill_names.get(index).and_then(Option::as_deref)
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
    skill_names: Option<Vec<String>>,
    manifest: Option<OwnedManifestFact>,
}

fn load_package_disk_state(
    inventory: &PackageInventory,
    lpm_root: Option<&lpm_common::LpmRoot>,
    baseline_index: Option<&crate::commands::audit::inventory::ProjectV2BaselineIndex>,
    requirements: QueryDataRequirements,
    skip_absent: bool,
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
        state.skill_names.resize(count, None);
    }
    if requirements.manifest_fields.any() {
        state.manifests.resize(count, None);
    }
    let project_root =
        crate::commands::audit::inventory::open_project_root(&inventory.discovery.project_root)
            .ok();
    let inspect_one = |index: usize,
                       package: &crate::commands::audit::discovery::DiscoveredPackage|
     -> Result<PackageDiskFacts, LpmError> {
        if skip_absent && is_confirmed_absent_package(inventory, index) {
            return Ok(PackageDiskFacts {
                has_scripts: None,
                is_built: None,
                skill_names: None,
                manifest: None,
            });
        }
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
            Some(
                crate::dependency_skills::skill_directory_names(&directory).map_err(|error| {
                    LpmError::Query(format!(
                        "cannot read skills for {}@{}: {error}",
                        package.name, package.version
                    ))
                })?,
            )
        } else {
            None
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
            .enumerate()
            .map(|(index, package)| {
                if failed.load(std::sync::atomic::Ordering::Acquire) {
                    return None;
                }
                let result = inspect_one(index, package);
                if result.is_err() {
                    failed.store(true, std::sync::atomic::Ordering::Release);
                }
                Some(result)
            })
            .collect();
        for (index, result) in results.into_iter().enumerate() {
            let facts = match result {
                Some(outcome) => outcome?,
                None => inspect_one(index, &inventory.discovery.packages[index])?,
            };
            record(index, facts);
        }
    } else {
        for (index, package) in inventory.discovery.packages.iter().enumerate() {
            record(index, inspect_one(index, package)?);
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
    licence: Option<serde_json::Value>,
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
                let mut licence = None;
                let mut licenses = None;
                let mut private = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "scripts" if self.want_scripts => scripts = Some(map.next_value()?),
                        "gypfile" if self.want_gypfile => gypfile = Some(map.next_value()?),
                        "license" if self.want_license => license = Some(map.next_value()?),
                        "licence" if self.want_license => licence = Some(map.next_value()?),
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
                    licence,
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
            let licenses = lpm_security::license::extract_manifest_licenses_from_fields(
                parsed.license.as_ref(),
                parsed.licence.as_ref(),
                parsed.licenses.as_ref(),
            );
            let expr =
                lpm_security::license::join_license_expressions(&licenses).unwrap_or_default();
            (Some(expr), licenses)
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

fn sanitize_mermaid_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') {
            continue;
        }
        match c {
            '"' => out.push_str("#quot;"),
            '<' => out.push_str("#lt;"),
            '>' => out.push_str("#gt;"),
            '&' => out.push_str("#amp;"),
            '#' => out.push_str("#35;"),
            '%' => out.push_str("#37;"),
            _ => out.push(c),
        }
    }
    out
}

/// Output matching packages as a Mermaid dependency subgraph for any package
/// manager (`lpm`, `npm`, `pnpm`, `yarn`, `bun`, or `node_modules`).
fn output_mermaid_edges(
    matched_indices: &[usize],
    all_packages: &[crate::commands::audit::discovery::DiscoveredPackage],
    nodes: &[usize],
    edges: &[(usize, usize)],
    selector_str: &str,
) {
    println!("graph TD");
    println!(
        "    %% lpm query \"{}\"",
        sanitize_mermaid_text(selector_str)
    );
    for &index in nodes {
        let package = &all_packages[index];
        let instance_suffix = package
            .instance_id
            .map(|instance_id| format!("\\n{}", &instance_id.to_string()[..12]))
            .unwrap_or_default();
        println!(
            "    n{index}[\"{}@{}{}\"]",
            sanitize_mermaid_text(&package.name),
            sanitize_mermaid_text(&package.version),
            instance_suffix
        );
    }
    for &(from, to) in edges {
        println!("    n{from} --> n{to}");
    }
    for &index in matched_indices {
        println!("    style n{index} fill:#f96,stroke:#333");
    }
}

fn mermaid_graph_from_dep_graph(
    matched_indices: &[usize],
    graph_keys: &[&str],
    dep_graph: &DepGraph<'_>,
) -> MermaidSubgraph {
    if matched_indices.is_empty() {
        return MermaidSubgraph::default();
    }
    let index_by_key: HashMap<&str, usize> = graph_keys
        .iter()
        .copied()
        .enumerate()
        .map(|(index, key)| (key, index))
        .collect();
    let mut nodes: HashSet<usize> = matched_indices.iter().copied().collect();
    let mut edges: HashSet<(usize, usize)> = HashSet::new();

    for &matched_idx in matched_indices {
        let matched_key = graph_keys[matched_idx];
        if let Some(children) = dep_graph.children.get(matched_key) {
            for &child_key in children {
                if let Some(&child_idx) = index_by_key.get(child_key) {
                    nodes.insert(child_idx);
                    edges.insert((matched_idx, child_idx));
                }
            }
        }
        if let Some(parents) = dep_graph.parents.get(matched_key) {
            for &parent_key in parents {
                if let Some(&parent_idx) = index_by_key.get(parent_key) {
                    nodes.insert(parent_idx);
                    edges.insert((parent_idx, matched_idx));
                }
            }
        }
    }

    let mut nodes = nodes.into_iter().collect::<Vec<_>>();
    nodes.sort_unstable();
    let mut edges = edges.into_iter().collect::<Vec<_>>();
    edges.sort_unstable();
    MermaidSubgraph { nodes, edges }
}

#[cfg(test)]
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
        let eval_v1 = evaluate_selector_matches(
            &inv,
            false,
            &sel_v1,
            true,
            false,
            false,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &empty,
            &empty,
            false,
        )
        .unwrap();
        assert_eq!(eval_v1.matched_indices, vec![1]);

        let sel_v2 = parse_selector("* > #foo@2.0.0").unwrap();
        let eval_v2 = evaluate_selector_matches(
            &inv,
            false,
            &sel_v2,
            true,
            false,
            false,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &empty,
            &empty,
            false,
        )
        .unwrap();
        assert_eq!(eval_v2.matched_indices, vec![2]);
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
                scoped_peers: false,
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
        let eval = evaluate_selector_matches(
            &inv,
            false,
            &sel_v1_bar,
            true,
            false,
            false,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        )
        .unwrap();
        assert_eq!(eval.matched_indices, vec![2]);
        assert_eq!(eval.undecided_count, 0);

        let sel_v2_bar = parse_selector("#foo@2.0.0 > #bar").unwrap();
        let eval = evaluate_selector_matches(
            &inv,
            false,
            &sel_v2_bar,
            true,
            false,
            false,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        )
        .unwrap();
        assert!(eval.matched_indices.is_empty());
        assert_eq!(eval.undecided_count, 0);

        let sel_root_foo = parse_selector(":root > #foo").unwrap();
        let eval = evaluate_selector_matches(
            &inv,
            false,
            &sel_root_foo,
            true,
            false,
            false,
            QueryDataRequirements::default(),
            &disk_state,
            &metadata_state,
            &external_state,
            &root_deps,
            &empty,
            false,
        )
        .unwrap();
        // Multiple Yarn PnP instances of root-declared `foo` are ambiguous, so
        // `:root > #foo` must stay undecided rather than matching both versions.
        assert!(eval.matched_indices.is_empty());
        assert_eq!(eval.undecided_count, 2);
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
                scoped_peers: false,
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
                scoped_peers: false,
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
                scoped_peers: false,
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
                scoped_peers: false,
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
        discovery
            .include_workspace_root_graph_with_options(
                true,
                false,
                crate::commands::audit::discovery::Reachability::Skip,
            )
            .unwrap();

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
                scoped_peers: false,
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
        let normal_discovery = PackageInventory::discover_for_query(
            dir.path(),
            false,
            false,
            crate::commands::audit::discovery::Reachability::Skip,
        )
        .unwrap();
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

    #[test]
    fn against_git_ref_validation_rejects_flags_colons_and_control_characters() {
        for valid in [
            "HEAD",
            "HEAD~1",
            "main",
            "origin/main",
            "v1.2.3",
            "abc123def",
        ] {
            assert!(
                validate_git_ref_for_against(valid).is_ok(),
                "expected valid git ref `{valid}` to pass"
            );
        }
        for invalid in [
            "",
            "--upload-pack=evil",
            "-flag",
            "HEAD:lpm.lock",
            "main branch",
            "HEAD\n",
            "HEAD\0",
        ] {
            assert!(
                validate_git_ref_for_against(invalid).is_err(),
                "expected invalid git ref `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn lpm_override_lookup_distinguishes_name_range_and_path_overrides() {
        let parent_a_id = lpm_common::PackageInstanceId::derive(
            "parent-a",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/parent-a",
        );
        let parent_b_id = lpm_common::PackageInstanceId::derive(
            "parent-b",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/parent-b",
        );
        let target_a_id = lpm_common::PackageInstanceId::derive(
            "leaf",
            "2.0.0",
            "registry+https://registry.npmjs.org",
            "root/parent-a/leaf",
        );
        let target_b_id = lpm_common::PackageInstanceId::derive(
            "leaf",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/parent-b/leaf",
        );
        let global_id = lpm_common::PackageInstanceId::derive(
            "pinned",
            "3.1.0",
            "registry+https://registry.npmjs.org",
            "root/pinned",
        );

        let mut parent_a = lpm_lockfile::LockedPackage {
            instance_id: Some(parent_a_id),
            name: "parent-a".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        parent_a
            .dependency_targets
            .insert("leaf".into(), target_a_id);
        let mut parent_b = lpm_lockfile::LockedPackage {
            instance_id: Some(parent_b_id),
            name: "parent-b".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        parent_b
            .dependency_targets
            .insert("leaf".into(), target_b_id);
        let leaf_a = lpm_lockfile::LockedPackage {
            instance_id: Some(target_a_id),
            name: "leaf".into(),
            version: "2.0.0".into(),
            ..Default::default()
        };
        let leaf_b = lpm_lockfile::LockedPackage {
            instance_id: Some(target_b_id),
            name: "leaf".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        let pinned = lpm_lockfile::LockedPackage {
            instance_id: Some(global_id),
            name: "pinned".into(),
            version: "3.1.0".into(),
            ..Default::default()
        };

        let mut root_importer = lpm_lockfile::ImporterSnapshot::default();
        root_importer
            .lpm_overrides
            .insert("parent-a>leaf".into(), "2.0.0".into());
        root_importer
            .overrides
            .insert("pinned".into(), "^3.0.0".into());
        root_importer
            .overrides
            .insert("ranged@<1.0.0".into(), "1.0.0".into());

        let ranged_id = lpm_common::PackageInstanceId::derive(
            "ranged",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/ranged",
        );
        let ranged = lpm_lockfile::LockedPackage {
            instance_id: Some(ranged_id),
            name: "ranged".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };

        let mut lf = lpm_lockfile::Lockfile {
            metadata: lpm_lockfile::LockfileMetadata {
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            packages: vec![parent_a, parent_b, leaf_a, leaf_b, pinned, ranged],
            ..Default::default()
        };
        lf.importers.insert(".".into(), root_importer);

        let lookup = build_lpm_override_lookup(&lf, None);
        assert_eq!(lookup.is_overridden(0, &lf.packages[0]), Some(false));
        assert_eq!(lookup.is_overridden(1, &lf.packages[1]), Some(false));
        assert_eq!(lookup.is_overridden(2, &lf.packages[2]), Some(true));
        assert_eq!(lookup.is_overridden(3, &lf.packages[3]), Some(false));
        assert_eq!(lookup.is_overridden(4, &lf.packages[4]), Some(true));
        // Range-qualified selector `ranged@<1.0.0 -> 1.0.0` stays Unknown because
        // `lpm.lock` does not record the natural pre-override version.
        assert_eq!(lookup.is_overridden(5, &lf.packages[5]), None);
    }

    #[test]
    fn mermaid_label_sanitization_strips_controls_and_encodes_directives() {
        assert_eq!(
            sanitize_mermaid_text("pkg\"<tag>&%%#\n\x1b[31m\u{2028}ok\r"),
            "pkg#quot;#lt;tag#gt;#amp;#37;#37;#35;[31mok"
        );
    }

    #[test]
    fn multi_instance_diff_never_mixes_fields_across_distinct_baseline_rows() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let int_x = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let int_y = "sha512-AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let mut baseline_lf = lpm_lockfile::Lockfile {
            metadata: lpm_lockfile::LockfileMetadata {
                lockfile_version: 9,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            packages: vec![
                lpm_lockfile::LockedPackage {
                    name: "dup".into(),
                    version: "1.0.0".into(),
                    source: Some("registry+https://a.example".into()),
                    integrity: Some(int_x.into()),
                    ..Default::default()
                },
                lpm_lockfile::LockedPackage {
                    name: "dup".into(),
                    version: "1.0.0".into(),
                    source: Some("registry+https://b.example".into()),
                    integrity: Some(int_y.into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        baseline_lf.packages.sort_by_key(|p| {
            let k = p.package_key();
            (k.name, k.version, k.source_id)
        });
        let baseline_toml = toml::to_string(&baseline_lf).unwrap();

        // Current row combines source A with integrity Y — matches NEITHER baseline row.
        baseline_lf.packages = vec![lpm_lockfile::LockedPackage {
            name: "dup".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://a.example".into()),
            integrity: Some(int_y.into()),
            ..Default::default()
        }];
        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/multi-diff"));
        discovery.manager = ManagerKind::Lpm;
        discovery.lockfile_path = Some(PathBuf::from("/tmp/multi-diff/lpm.lock"));
        discovery.is_degraded = false;
        discovery.packages = vec![DiscoveredPackage {
            name: "dup".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/dup".into(),
            integrity: Some(int_y.into()),
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: ScanMode::RegistryAndStore,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: Vec::new(),
        }];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(baseline_lf));
        let inv = PackageInventory::from_lockfile_only(discovery);
        let parsed = parse_baseline_lockfile(
            &inv.discovery,
            "baseline.lock",
            BaselineLockfileInput::Text(baseline_toml),
        )
        .unwrap();
        let facts = load_diff_facts(
            &inv,
            true,
            &parsed,
            DiffFieldRequirements {
                any_changed: true,
                integrity: true,
                source: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        // Neither baseline row matches (source A, integrity Y), so the ambiguous
        // comparison must stay Unknown (`None`), never falsely `Some(false)`.
        assert_eq!(facts[0].integrity_changed, None);
        assert_eq!(facts[0].source_changed, None);
        assert_eq!(facts[0].any_changed, None);
    }

    #[test]
    fn foreign_npm_diff_matches_duplicate_instances_by_lockfile_path() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let int_a = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let int_b = "sha512-AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let baseline_json = format!(
            r#"{{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "app", "version": "1.0.0" }},
    "node_modules/a/node_modules/dup": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/dup/-/dup-1.0.0.tgz",
      "integrity": "{int_a}"
    }},
    "node_modules/b/node_modules/dup": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/dup/-/dup-1.0.0.tgz",
      "integrity": "{int_b}"
    }}
  }}
}}"#
        );

        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/npm-dup-diff"));
        discovery.manager = ManagerKind::Npm;
        discovery.lockfile_path = Some(PathBuf::from("/tmp/npm-dup-diff/package-lock.json"));
        discovery.is_degraded = false;
        // Instance `b` changed from `int_b` to `int_a` (matching `a`'s hash).
        discovery.packages = vec![
            DiscoveredPackage {
                name: "dup".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/a/node_modules/dup".into(),
                integrity: Some(int_a.into()),
                patch_sha256: None,
                resolved_url: Some("https://registry.npmjs.org/dup/-/dup-1.0.0.tgz".into()),
                local_source_dir: None,
                scan_mode: ScanMode::FullLocal,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
            DiscoveredPackage {
                name: "dup".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/b/node_modules/dup".into(),
                integrity: Some(int_a.into()),
                patch_sha256: None,
                resolved_url: Some("https://registry.npmjs.org/dup/-/dup-1.0.0.tgz".into()),
                local_source_dir: None,
                scan_mode: ScanMode::FullLocal,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
        ];
        let inv = PackageInventory::from_lockfile_only(discovery);
        let parsed = parse_baseline_lockfile(
            &inv.discovery,
            "baseline.json",
            BaselineLockfileInput::Text(baseline_json),
        )
        .unwrap();
        let facts = load_diff_facts(
            &inv,
            false,
            &parsed,
            DiffFieldRequirements {
                any_changed: true,
                integrity: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(facts[0].integrity_changed, Some(false));
        assert_eq!(
            facts[1].integrity_changed,
            Some(true),
            "instance `b` changed from int_b to int_a and must be detected via its exact npm lockfile path"
        );
    }

    #[test]
    fn yarn_and_bun_missing_selector_is_unknown_without_exact_install_paths() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        for manager in [ManagerKind::Yarn, ManagerKind::Bun] {
            let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/yarn-miss"));
            discovery.manager = manager;
            discovery.is_degraded = false;
            discovery.packages = vec![
                DiscoveredPackage {
                    name: "nested-absent".into(),
                    version: "1.0.0".into(),
                    instance_id: None,
                    path: "node_modules/nested-absent".into(),
                    integrity: None,
                    patch_sha256: None,
                    resolved_url: None,
                    local_source_dir: None,
                    scan_mode: ScanMode::LocalMissing,
                    is_dev: false,
                    is_optional: false,
                    platform_skipped: false,
                    installed: None,
                    dependencies: Vec::new(),
                },
                DiscoveredPackage {
                    name: "shared-present".into(),
                    version: "1.0.0".into(),
                    instance_id: None,
                    path: "node_modules/shared-present".into(),
                    integrity: None,
                    patch_sha256: None,
                    resolved_url: None,
                    local_source_dir: None,
                    scan_mode: ScanMode::FullLocal,
                    is_dev: false,
                    is_optional: false,
                    platform_skipped: false,
                    installed: None,
                    dependencies: Vec::new(),
                },
            ];
            let inv = PackageInventory::from_lockfile_only(discovery);
            let facts = build_inventory_facts(&inv, false, &[]);
            assert_eq!(
                facts[0].is_missing, None,
                "{manager} speculative probe must return Unknown for `:missing`"
            );
            assert_eq!(
                facts[1].is_missing, None,
                "{manager} speculative probe must return Unknown for `:not(:missing)`"
            );
        }
    }

    #[test]
    fn lpm_missing_treats_absent_optional_and_dev_only_packages_as_unknown() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, Installation, ManagerKind, ScanMode,
        };

        let source = "registry+https://registry.npmjs.org";
        let prod_id = lpm_common::PackageInstanceId::derive("prod-miss", "1.0.0", source, "p");
        let opt_id = lpm_common::PackageInstanceId::derive("opt-miss", "1.0.0", source, "o");
        let dev_id = lpm_common::PackageInstanceId::derive("dev-miss", "1.0.0", source, "d");

        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lf.packages = vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(dev_id),
                name: "dev-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(opt_id),
                name: "opt-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                optional: true,
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(prod_id),
                name: "prod-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            },
        ];
        lf.root_resolutions.insert(
            "prod-miss".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(prod_id),
                package: "prod-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        lf.root_resolutions.insert(
            "opt-miss".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(opt_id),
                package: "opt-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        lf.root_resolutions.insert(
            "dev-miss".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(dev_id),
                package: "dev-miss".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        let mut imp = lpm_lockfile::ImporterSnapshot::default();
        imp.dependencies.insert("prod-miss".into(), "1.0.0".into());
        imp.optional_dependencies
            .insert("opt-miss".into(), "1.0.0".into());
        imp.dev_dependencies
            .insert("dev-miss".into(), "1.0.0".into());
        lf.importers.insert(".".into(), imp);

        let mk_pkg =
            |name: &str, id: lpm_common::PackageInstanceId, is_optional: bool| DiscoveredPackage {
                name: name.into(),
                version: "1.0.0".into(),
                instance_id: Some(id),
                path: format!("node_modules/{name}"),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional,
                platform_skipped: false,
                installed: Some(Installation::Absent),
                dependencies: Vec::new(),
            };
        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/lpm-miss"));
        discovery.manager = ManagerKind::Lpm;
        discovery.is_degraded = false;
        discovery.packages = vec![
            mk_pkg("dev-miss", dev_id, false),
            mk_pkg("opt-miss", opt_id, true),
            mk_pkg("prod-miss", prod_id, false),
        ];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(lf));
        let inv = PackageInventory::from_lockfile_only(discovery);
        let scopes = build_scope_facts(
            &inv,
            true,
            ScopeFieldRequirements {
                prod_dev: true,
                ..Default::default()
            },
        );
        let facts = build_inventory_facts(&inv, true, &scopes);
        assert_eq!(
            facts[0].is_missing, None,
            "absent dev-only row must be Unknown"
        );
        assert_eq!(
            facts[1].is_missing, None,
            "absent optional row must be Unknown"
        );
        assert_eq!(
            facts[2].is_missing,
            Some(true),
            "absent required prod row must be missing"
        );
    }

    #[test]
    fn lpm_dependency_diff_tolerates_legacy_to_target_format_upgrade() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let source = "registry+https://registry.npmjs.org";
        let int_a = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let dep_id = lpm_common::PackageInstanceId::derive("dep", "1.0.0", source, "d");
        let app_id = lpm_common::PackageInstanceId::derive("app", "1.0.0", source, "a");

        let peer_id = lpm_common::PackageInstanceId::derive("peer-lib", "2.0.0", source, "p");

        // Legacy v9 baseline uses `dependencies`, `alias_dependencies`, and `peers`
        // without `dependency_targets` or `peer_targets`.
        let baseline_lf = lpm_lockfile::Lockfile {
            metadata: lpm_lockfile::LockfileMetadata {
                lockfile_version: 9,
                resolved_with: None,
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            packages: vec![
                lpm_lockfile::LockedPackage {
                    name: "app".into(),
                    version: "1.0.0".into(),
                    source: Some(source.into()),
                    integrity: Some(int_a.into()),
                    dependencies: vec!["local-alias@1.0.0".into()],
                    alias_dependencies: vec![["local-alias".into(), "dep".into()]],
                    peers: vec!["peer-lib@2.0.0".into()],
                    ..Default::default()
                },
                lpm_lockfile::LockedPackage {
                    name: "dep".into(),
                    version: "1.0.0".into(),
                    source: Some(source.into()),
                    integrity: Some(int_a.into()),
                    ..Default::default()
                },
                lpm_lockfile::LockedPackage {
                    name: "peer-lib".into(),
                    version: "2.0.0".into(),
                    source: Some(source.into()),
                    integrity: Some(int_a.into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let baseline_toml = toml::to_string(&baseline_lf).unwrap();

        // Current v10 lockfile uses `dependency_targets` and `peer_targets`.
        let mut current_lf = lpm_lockfile::Lockfile::default();
        current_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        let mut app_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(app_id),
            name: "app".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            integrity: Some(int_a.into()),
            ..Default::default()
        };
        app_pkg
            .dependency_targets
            .insert("local-alias".into(), dep_id);
        app_pkg.peer_targets.insert("peer-lib".into(), peer_id);
        let dep_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(dep_id),
            name: "dep".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            integrity: Some(int_a.into()),
            ..Default::default()
        };
        let peer_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(peer_id),
            name: "peer-lib".into(),
            version: "2.0.0".into(),
            source: Some(source.into()),
            integrity: Some(int_a.into()),
            ..Default::default()
        };
        current_lf.packages = vec![app_pkg, dep_pkg, peer_pkg];

        let mut discovery = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/fmt-upgrade"));
        discovery.manager = ManagerKind::Lpm;
        discovery.lockfile_path = Some(PathBuf::from("/tmp/fmt-upgrade/lpm.lock"));
        discovery.is_degraded = false;
        discovery.packages = vec![
            DiscoveredPackage {
                name: "app".into(),
                version: "1.0.0".into(),
                instance_id: Some(app_id),
                path: "node_modules/app".into(),
                integrity: Some(int_a.into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: vec![
                    ("dep".into(), "1.0.0".into()),
                    ("peer-lib".into(), "2.0.0".into()),
                ],
            },
            DiscoveredPackage {
                name: "dep".into(),
                version: "1.0.0".into(),
                instance_id: Some(dep_id),
                path: "node_modules/dep".into(),
                integrity: Some(int_a.into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
            DiscoveredPackage {
                name: "peer-lib".into(),
                version: "2.0.0".into(),
                instance_id: Some(peer_id),
                path: "node_modules/peer-lib".into(),
                integrity: Some(int_a.into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
        ];
        discovery.set_lpm_lockfile_for_test(std::sync::Arc::new(current_lf));
        let inv = PackageInventory::from_lockfile_only(discovery);
        let parsed = parse_baseline_lockfile(
            &inv.discovery,
            "baseline.lock",
            BaselineLockfileInput::Text(baseline_toml),
        )
        .unwrap();
        let facts = load_diff_facts(
            &inv,
            true,
            &parsed,
            DiffFieldRequirements {
                any_changed: true,
                dependencies: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(
            facts[0].dependencies_changed,
            Some(false),
            "unchanged aliased dep and peer across legacy-to-targets lockfile upgrade must not flag as changed"
        );

        // Missing target instance in `by_instance` must fail closed to `None`.
        let dangling_id = lpm_common::PackageInstanceId::derive("gone", "1.0.0", source, "gone");
        let mut dangling_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(app_id),
            name: "app".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        dangling_pkg
            .dependency_targets
            .insert("gone".into(), dangling_id);
        assert_eq!(
            lpm_package_dep_tuples(&dangling_pkg, &HashMap::new(), true),
            None,
            "unresolved target instance must return None rather than silently dropping the edge"
        );
    }

    #[test]
    fn pnpm_and_npm_dev_missing_fail_closed_when_prod_scope_is_not_confirmed() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        // pnpm v9 virtual store path absent: prod/dev/optional status is not
        // authoritative on snapshots, so `:missing` must return Unknown (`None`).
        let mut pnpm_disc = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/pnpm-miss"));
        pnpm_disc.manager = ManagerKind::Pnpm;
        pnpm_disc.is_degraded = false;
        pnpm_disc.packages = vec![DiscoveredPackage {
            name: "dev-or-opt".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/.pnpm/dev-or-opt@1.0.0/node_modules/dev-or-opt".into(),
            integrity: None,
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: ScanMode::LocalMissing,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: Vec::new(),
        }];
        let pnpm_inv = PackageInventory::from_lockfile_only(pnpm_disc);
        let pnpm_scopes = build_scope_facts(
            &pnpm_inv,
            false,
            ScopeFieldRequirements {
                prod_dev: true,
                ..Default::default()
            },
        );
        let pnpm_facts = build_inventory_facts(&pnpm_inv, false, &pnpm_scopes);
        assert_eq!(
            pnpm_facts[0].is_missing, None,
            "pnpm absent virtual-store snapshot must fail closed to Unknown"
        );

        // npm without `.package-lock.json`: absent dev-only row must be Unknown,
        // while absent required prod row is confirmed missing (`Some(true)`).
        let mut npm_disc = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/npm-dev-miss"));
        npm_disc.manager = ManagerKind::Npm;
        npm_disc.is_degraded = false;
        npm_disc.packages = vec![
            DiscoveredPackage {
                name: "dev-absent".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/dev-absent".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::LocalMissing,
                is_dev: true,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
            DiscoveredPackage {
                name: "prod-absent".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/prod-absent".into(),
                integrity: None,
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::LocalMissing,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
        ];
        let npm_inv = PackageInventory::from_lockfile_only(npm_disc);
        let npm_scopes = build_scope_facts(
            &npm_inv,
            false,
            ScopeFieldRequirements {
                prod_dev: true,
                ..Default::default()
            },
        );
        let npm_facts = build_inventory_facts(&npm_inv, false, &npm_scopes);
        assert_eq!(npm_facts[0].is_missing, None);
        assert_eq!(npm_facts[1].is_missing, Some(true));
    }

    #[test]
    fn member_path_override_ignores_workspace_added_parents() {
        let source = "registry+https://registry.npmjs.org";
        let child_id = lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "child");
        let root_parent_id =
            lpm_common::PackageInstanceId::derive("parent", "1.0.0", source, "root-parent");

        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        let child_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(child_id),
            name: "child".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            ..Default::default()
        };
        let mut root_parent = lpm_lockfile::LockedPackage {
            instance_id: Some(root_parent_id),
            name: "parent".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            ..Default::default()
        };
        root_parent
            .dependency_targets
            .insert("child".into(), child_id);
        lf.packages = vec![child_pkg, root_parent];
        let mut imp = lpm_lockfile::ImporterSnapshot::default();
        imp.overrides.insert("parent>child".into(), "1.0.0".into());
        lf.importers.insert(".".into(), imp);

        // Excluding workspace-added parent index 1 prevents root-only `parent` from
        // satisfying the member's `parent>child` path override on shared `child`.
        let excluded = HashSet::from([1usize]);
        let lookup = build_lpm_override_lookup(&lf, Some(&excluded));
        assert_eq!(lookup.is_overridden(0, &lf.packages[0]), Some(false));
    }

    #[test]
    fn query_match_set_requires_exact_integrity_for_blocked_packages() {
        use crate::build_state::BlockedPackage;
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let mut disc = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/proj"));
        disc.manager = ManagerKind::Lpm;
        disc.packages = vec![DiscoveredPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/foo".into(),
            integrity: Some("sha512-registry".into()),
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: ScanMode::RegistryAndStore,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: Vec::new(),
        }];
        let inv = PackageInventory::from_lockfile_only(disc);
        let match_set = QueryMatchSet::from_inventory("#foo".into(), &inv, &[0], 0);

        let registry_blocked = BlockedPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            integrity: Some("sha512-registry".into()),
            script_hash: Some("sha256-aaa".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: None,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        };
        let git_blocked_without_integrity = BlockedPackage {
            integrity: None,
            script_hash: Some("sha256-bbb".into()),
            ..registry_blocked.clone()
        };

        assert!(match_set.matches_blocked_package(&registry_blocked));
        assert!(
            !match_set.matches_blocked_package(&git_blocked_without_integrity),
            "a matched registry package with integrity must not approve a blocked package with missing integrity"
        );
    }

    #[test]
    fn query_match_set_does_not_cross_match_legacy_lockfile_packages_with_different_source() {
        use crate::commands::audit::discovery::{
            DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
        };

        let mut lf = lpm_lockfile::Lockfile::default();
        let registry_row = lpm_lockfile::LockedPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-reg".into()),
            instance_id: None,
            ..Default::default()
        };
        let git_row = lpm_lockfile::LockedPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            source: Some("git+https://example.com/foo.git#deadbeef".into()),
            integrity: None,
            instance_id: None,
            ..Default::default()
        };
        lf.packages = vec![registry_row.clone(), git_row.clone()];

        let mut disc = DiscoveryResult::nothing_installed(PathBuf::from("/tmp/proj"));
        disc.manager = ManagerKind::Lpm;
        disc.set_lpm_lockfile_for_test(std::sync::Arc::new(lf));
        disc.packages = vec![
            DiscoveredPackage {
                name: "foo".into(),
                version: "1.0.0".into(),
                instance_id: None,
                path: "node_modules/foo".into(),
                integrity: Some("sha512-reg".into()),
                patch_sha256: None,
                resolved_url: None,
                local_source_dir: None,
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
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
                scan_mode: ScanMode::RegistryAndStore,
                is_dev: false,
                is_optional: false,
                platform_skipped: false,
                installed: None,
                dependencies: Vec::new(),
            },
        ];
        let inv = PackageInventory::from_lockfile_only(disc);
        let match_set = QueryMatchSet::from_inventory(":type(registry)".into(), &inv, &[0], 0);

        assert!(match_set.matches_locked_package(&registry_row));
        assert!(
            !match_set.matches_locked_package(&git_row),
            "legacy lockfile row with different source/integrity must not match"
        );

        // Even when integrity is identical, differing sources must not cross-match
        // in `matches_discovered_package_with_source` (used by `audit --query`).
        let same_integrity_pkg = DiscoveredPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            instance_id: None,
            path: "node_modules/foo".into(),
            integrity: Some("sha512-reg".into()),
            patch_sha256: None,
            resolved_url: None,
            local_source_dir: None,
            scan_mode: ScanMode::RegistryAndStore,
            is_dev: false,
            is_optional: false,
            platform_skipped: false,
            installed: None,
            dependencies: Vec::new(),
        };
        assert!(match_set.matches_discovered_package_with_source(
            &same_integrity_pkg,
            Some("registry+https://registry.npmjs.org"),
        ));
        assert!(
            !match_set.matches_discovered_package_with_source(
                &same_integrity_pkg,
                Some("tarball+https://example.com/foo.tgz"),
            ),
            "legacy discovered row with identical integrity but different source must not match"
        );
    }

    #[tokio::test]
    async fn named_diff_checks_isolate_workspace_root_and_member_only_baseline_projections() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let member_dir = ws_root.join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"dependencies":{"shared":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"1.0.0"}}"#,
        )
        .unwrap();

        let source = "registry+https://registry.npmjs.org";
        let shared_id = lpm_common::PackageInstanceId::derive("shared", "1.0.0", source, "shared");
        let shared_pkg = lpm_lockfile::LockedPackage {
            instance_id: Some(shared_id),
            name: "shared".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .into(),
            ),
            ..Default::default()
        };

        let mut root_standalone = lpm_lockfile::Lockfile::default();
        root_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        root_standalone.add_package(shared_pkg);
        root_standalone.root_resolutions.insert(
            "shared".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(shared_id),
                package: "shared".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        let mut root_imp = lpm_lockfile::ImporterSnapshot::default();
        root_imp
            .dependencies
            .insert("shared".into(), "1.0.0".into());
        root_standalone.importers.insert(".".into(), root_imp);

        let mut empty_member_standalone = lpm_lockfile::Lockfile::default();
        empty_member_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;

        // Baseline lockfile: `shared` is at workspace root `.`, NOT in `packages/app`.
        let mut baseline_lf = lpm_lockfile::Lockfile::default();
        baseline_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        baseline_lf
            .absorb_importer(".", root_standalone.clone())
            .unwrap();
        baseline_lf
            .absorb_importer("packages/app", empty_member_standalone)
            .unwrap();
        let baseline_path = ws_root.join("baseline.lpm.lock");
        baseline_lf.write_all(&baseline_path).unwrap();

        // Current lockfile: `shared` is NOW ALSO added to `packages/app`.
        let mut current_lf = lpm_lockfile::Lockfile::default();
        current_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        current_lf
            .absorb_importer(".", root_standalone.clone())
            .unwrap();
        current_lf
            .absorb_importer("packages/app", root_standalone)
            .unwrap();
        current_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

        // Put the `:workspace-root` check alphabetically FIRST (`a-ws-added`) and
        // the member-only check SECOND (`b-member-added`).
        let queries = serde_json::json!({
            "a-ws-added": {
                "selector": ":workspace-root > :added",
                "fromLockfile": true
            },
            "b-member-added": {
                "selector": ":added",
                "fromLockfile": true
            }
        });

        let client = RegistryClient::new();
        let outcome = evaluate_named_checks(
            &client,
            &member_dir,
            Some(&queries),
            None,
            true,
            Some(baseline_path.to_str().unwrap()),
            false,
            true,
        )
        .await
        .unwrap();

        assert_eq!(outcome.results.len(), 2);
        let ws_res = outcome
            .results
            .iter()
            .find(|r| r.name == "a-ws-added")
            .unwrap();
        let member_res = outcome
            .results
            .iter()
            .find(|r| r.name == "b-member-added")
            .unwrap();
        assert_eq!(ws_res.count, 0, "shared already existed at workspace root");
        assert!(ws_res.passed);
        assert_eq!(
            member_res.count, 1,
            "shared is newly added to packages/app and must not be masked by workspace-root baseline"
        );
        assert!(!member_res.passed);
    }

    #[tokio::test]
    async fn workspace_root_audit_query_propagates_member_direct_prod_dev_peer_and_root_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let app_dir = ws_root.join("packages/app");
        let web_dir = ws_root.join("packages/web");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&web_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_dir.join("package.json"),
            r#"{
                "name": "app",
                "version": "1.0.0",
                "dependencies": { "shared-name": "1.0.0" },
                "devDependencies": { "app-dev": "1.0.0" },
                "peerDependencies": { "app-peer": "1.0.0" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            web_dir.join("package.json"),
            r#"{
                "name": "web",
                "version": "1.0.0",
                "devDependencies": { "shared-name": "2.0.0" }
            }"#,
        )
        .unwrap();

        let id_app_prod = lpm_common::PackageInstanceId::derive(
            "shared-name",
            "1.0.0",
            "",
            "node_modules/shared-name",
        );
        let id_app_trans = lpm_common::PackageInstanceId::derive(
            "app-trans",
            "1.0.0",
            "",
            "node_modules/app-trans",
        );
        let id_app_dev =
            lpm_common::PackageInstanceId::derive("app-dev", "1.0.0", "", "node_modules/app-dev");
        let id_app_peer =
            lpm_common::PackageInstanceId::derive("app-peer", "1.0.0", "", "node_modules/app-peer");
        let id_web_dev = lpm_common::PackageInstanceId::derive(
            "shared-name",
            "2.0.0",
            "",
            "node_modules/shared-name",
        );

        let mut app_lf = lpm_lockfile::Lockfile::default();
        app_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        app_lf.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "shared-name".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_prod),
                integrity: Some(lpm_store::compute_sri_hash(b"shared-1")),
                dependencies: vec!["app-trans@1.0.0".into()],
                dependency_targets: std::collections::BTreeMap::from([(
                    "app-trans".into(),
                    id_app_trans,
                )]),
                peer_edges: vec![lpm_common::PeerEdge {
                    local_name: "app-peer".into(),
                    target_name: "app-peer".into(),
                    target_version: "1.0.0".into(),
                    target_wrapper_id: None,
                    optional: false,
                }],
                peer_targets: std::collections::BTreeMap::from([("app-peer".into(), id_app_peer)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "app-trans".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_trans),
                integrity: Some(lpm_store::compute_sri_hash(b"app-trans")),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "app-dev".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_dev),
                integrity: Some(lpm_store::compute_sri_hash(b"app-dev")),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "app-peer".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_peer),
                integrity: Some(lpm_store::compute_sri_hash(b"app-peer")),
                ..Default::default()
            },
        ];
        app_lf.root_resolutions.insert(
            "shared-name".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-name".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_prod),
                source: None,
            },
        );
        app_lf.root_resolutions.insert(
            "app-dev".into(),
            lpm_lockfile::LockedRootResolution {
                package: "app-dev".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_dev),
                source: None,
            },
        );
        app_lf.root_resolutions.insert(
            "app-peer".into(),
            lpm_lockfile::LockedRootResolution {
                package: "app-peer".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_app_peer),
                source: None,
            },
        );
        app_lf.ambient_peer_installs.push("app-peer".into());
        let mut app_imp = lpm_lockfile::ImporterSnapshot::default();
        app_imp
            .dependencies
            .insert("shared-name".into(), "1.0.0".into());
        app_imp
            .dev_dependencies
            .insert("app-dev".into(), "1.0.0".into());
        app_imp
            .peer_dependencies
            .insert("app-peer".into(), "1.0.0".into());
        app_lf.importers.insert(".".into(), app_imp);

        let mut web_lf = lpm_lockfile::Lockfile::default();
        web_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        web_lf.packages = vec![lpm_lockfile::LockedPackage {
            name: "shared-name".into(),
            version: "2.0.0".into(),
            instance_id: Some(id_web_dev),
            integrity: Some(lpm_store::compute_sri_hash(b"shared-2")),
            ..Default::default()
        }];
        web_lf.root_resolutions.insert(
            "shared-name".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-name".into(),
                version: "2.0.0".into(),
                instance_id: Some(id_web_dev),
                source: None,
            },
        );
        let mut web_imp = lpm_lockfile::ImporterSnapshot::default();
        web_imp
            .dev_dependencies
            .insert("shared-name".into(), "2.0.0".into());
        web_lf.importers.insert(".".into(), web_imp);

        let mut union_lf = lpm_lockfile::Lockfile::default();
        union_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        union_lf.absorb_importer("packages/app", app_lf).unwrap();
        union_lf.absorb_importer("packages/web", web_lf).unwrap();
        union_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

        let client = RegistryClient::new();
        let eval_selector = |raw: &str| {
            let client = client.clone_with_config();
            let ws_root = ws_root.to_path_buf();
            let raw = raw.to_string();
            async move {
                let selector = parse_query_selector(&raw).unwrap();
                let res = evaluate_project_query_with_inventory(
                    &client,
                    &ws_root,
                    &selector,
                    QueryEvalOptions {
                        keep_omitted_rows: true,
                        populate_lpm_dependencies: true,
                        include_workspace_members: true,
                    },
                )
                .await
                .unwrap();
                let mut matched: Vec<String> = res
                    .matched_indices
                    .iter()
                    .map(|&idx| {
                        let p = &res.inventory.discovery.packages[idx];
                        format!("{}@{}", p.name, p.version)
                    })
                    .collect();
                matched.sort();
                matched
            }
        };

        assert_eq!(
            eval_selector(":direct").await,
            vec![
                "app-dev@1.0.0",
                "app-peer@1.0.0",
                "shared-name@1.0.0",
                "shared-name@2.0.0",
            ]
        );
        assert_eq!(eval_selector(":transitive").await, vec!["app-trans@1.0.0"]);
        assert_eq!(
            eval_selector(":prod").await,
            vec!["app-peer@1.0.0", "app-trans@1.0.0", "shared-name@1.0.0"]
        );
        assert_eq!(
            eval_selector(":dev").await,
            vec!["app-dev@1.0.0", "shared-name@2.0.0"]
        );
        assert_eq!(eval_selector(":peer").await, vec!["app-peer@1.0.0"]);
        assert_eq!(
            eval_selector(":root > *").await,
            vec![
                "app-dev@1.0.0",
                "app-peer@1.0.0",
                "shared-name@1.0.0",
                "shared-name@2.0.0",
            ]
        );
        assert_eq!(
            eval_selector(":root > * > *").await,
            vec!["app-peer@1.0.0", "app-trans@1.0.0"]
        );
    }

    #[tokio::test]
    async fn workspace_query_remaps_deduplicated_member_edges_for_root_bar_foo_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let app_dir = ws_root.join("packages/app");
        let web_dir = ws_root.join("packages/web");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&web_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            web_dir.join("package.json"),
            r#"{"name":"web","version":"1.0.0","dependencies":{"bar":"1.0.0"}}"#,
        )
        .unwrap();

        let foo_sri = lpm_store::compute_sri_hash(b"foo@1.0.0");
        let bar_sri = lpm_store::compute_sri_hash(b"bar@1.0.0");
        let id_foo_app =
            lpm_common::PackageInstanceId::derive("foo", "1.0.0", "", "node_modules/foo");
        let id_bar_web =
            lpm_common::PackageInstanceId::derive("bar", "1.0.0", "", "node_modules/bar");
        let id_foo_web = lpm_common::PackageInstanceId::derive(
            "foo",
            "1.0.0",
            "",
            "node_modules/bar/node_modules/foo",
        );
        assert_ne!(id_foo_app, id_foo_web);

        let mut app_lf = lpm_lockfile::Lockfile::default();
        app_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        app_lf.packages = vec![lpm_lockfile::LockedPackage {
            name: "foo".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_foo_app),
            integrity: Some(foo_sri.clone()),
            ..Default::default()
        }];
        app_lf.root_resolutions.insert(
            "foo".into(),
            lpm_lockfile::LockedRootResolution {
                package: "foo".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_foo_app),
                source: None,
            },
        );
        let mut app_imp = lpm_lockfile::ImporterSnapshot::default();
        app_imp.dependencies.insert("foo".into(), "1.0.0".into());
        app_lf.importers.insert(".".into(), app_imp);

        let mut web_lf = lpm_lockfile::Lockfile::default();
        web_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        web_lf.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "bar".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_bar_web),
                integrity: Some(bar_sri),
                dependencies: vec!["foo@1.0.0".into()],
                dependency_targets: std::collections::BTreeMap::from([("foo".into(), id_foo_web)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "foo".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_foo_web),
                integrity: Some(foo_sri),
                ..Default::default()
            },
        ];
        web_lf.root_resolutions.insert(
            "bar".into(),
            lpm_lockfile::LockedRootResolution {
                package: "bar".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_bar_web),
                source: None,
            },
        );
        let mut web_imp = lpm_lockfile::ImporterSnapshot::default();
        web_imp.dependencies.insert("bar".into(), "1.0.0".into());
        web_lf.importers.insert(".".into(), web_imp);

        let mut union_lf = lpm_lockfile::Lockfile::default();
        union_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        union_lf.absorb_importer("packages/app", app_lf).unwrap();
        union_lf.absorb_importer("packages/web", web_lf).unwrap();
        union_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

        let client = RegistryClient::new();
        let selector = parse_query_selector(":root > #bar > #foo").unwrap();
        let res = evaluate_project_query_with_inventory(
            &client,
            ws_root,
            &selector,
            QueryEvalOptions {
                keep_omitted_rows: true,
                populate_lpm_dependencies: true,
                include_workspace_members: true,
            },
        )
        .await
        .unwrap();
        res.match_set.require_decided().unwrap();
        let matched: Vec<String> = res
            .matched_indices
            .iter()
            .map(|&idx| {
                let p = &res.inventory.discovery.packages[idx];
                format!("{}@{}", p.name, p.version)
            })
            .collect();
        assert_eq!(matched, vec!["foo@1.0.0"]);
    }

    #[tokio::test]
    async fn workspace_query_disambiguates_member_rows_sharing_package_instance_id() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let app_dir = ws_root.join("packages/app");
        let web_dir = ws_root.join("packages/web");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&web_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            web_dir.join("package.json"),
            r#"{"name":"web","version":"1.0.0","devDependencies":{"shared":"1.0.0"}}"#,
        )
        .unwrap();

        let colliding_id =
            lpm_common::PackageInstanceId::derive("shared", "1.0.0", "", "node_modules/shared");
        let id_dep_a =
            lpm_common::PackageInstanceId::derive("dep-a", "1.0.0", "", "node_modules/dep-a");
        let id_dep_b =
            lpm_common::PackageInstanceId::derive("dep-b", "1.0.0", "", "node_modules/dep-b");

        let mut app_lf = lpm_lockfile::Lockfile::default();
        app_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        app_lf.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "shared".into(),
                version: "1.0.0".into(),
                instance_id: Some(colliding_id),
                integrity: Some(lpm_store::compute_sri_hash(b"shared-app")),
                dependencies: vec!["dep-a@1.0.0".into()],
                dependency_targets: std::collections::BTreeMap::from([("dep-a".into(), id_dep_a)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "dep-a".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_dep_a),
                integrity: Some(lpm_store::compute_sri_hash(b"dep-a")),
                ..Default::default()
            },
        ];
        app_lf.root_resolutions.insert(
            "shared".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared".into(),
                version: "1.0.0".into(),
                instance_id: Some(colliding_id),
                source: None,
            },
        );
        let mut app_imp = lpm_lockfile::ImporterSnapshot::default();
        app_imp.dependencies.insert("shared".into(), "1.0.0".into());
        app_lf.importers.insert(".".into(), app_imp);

        let mut web_lf = lpm_lockfile::Lockfile::default();
        web_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        web_lf.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "shared".into(),
                version: "1.0.0".into(),
                instance_id: Some(colliding_id),
                integrity: Some(lpm_store::compute_sri_hash(b"shared-web")),
                dependencies: vec!["dep-b@1.0.0".into()],
                dependency_targets: std::collections::BTreeMap::from([("dep-b".into(), id_dep_b)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "dep-b".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_dep_b),
                integrity: Some(lpm_store::compute_sri_hash(b"dep-b")),
                ..Default::default()
            },
        ];
        web_lf.root_resolutions.insert(
            "shared".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared".into(),
                version: "1.0.0".into(),
                instance_id: Some(colliding_id),
                source: None,
            },
        );
        let mut web_imp = lpm_lockfile::ImporterSnapshot::default();
        web_imp
            .dev_dependencies
            .insert("shared".into(), "1.0.0".into());
        web_lf.importers.insert(".".into(), web_imp);

        let mut union_lf = lpm_lockfile::Lockfile::default();
        union_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        union_lf.absorb_importer("packages/app", app_lf).unwrap();
        union_lf.absorb_importer("packages/web", web_lf).unwrap();
        union_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

        let client = RegistryClient::new();
        let eval_paths = |raw: &str| {
            let client = client.clone_with_config();
            let ws_root = ws_root.to_path_buf();
            let raw = raw.to_string();
            async move {
                let selector = parse_query_selector(&raw).unwrap();
                let res = evaluate_project_query_with_inventory(
                    &client,
                    &ws_root,
                    &selector,
                    QueryEvalOptions {
                        keep_omitted_rows: true,
                        populate_lpm_dependencies: true,
                        include_workspace_members: true,
                    },
                )
                .await
                .unwrap();
                res.match_set.require_decided().unwrap();
                let mut paths: Vec<String> = res
                    .matched_indices
                    .iter()
                    .map(|&idx| res.inventory.discovery.packages[idx].path.clone())
                    .collect();
                paths.sort();
                paths
            }
        };

        assert_eq!(
            eval_paths(":direct").await,
            vec![
                "packages/app/node_modules/shared",
                "packages/web/node_modules/shared",
            ]
        );
        assert_eq!(
            eval_paths(":prod").await,
            vec![
                "packages/app/node_modules/dep-a",
                "packages/app/node_modules/shared",
            ]
        );
        assert_eq!(
            eval_paths(":dev").await,
            vec![
                "packages/web/node_modules/dep-b",
                "packages/web/node_modules/shared",
            ]
        );
        assert_eq!(
            eval_paths(":root > #shared > #dep-a").await,
            vec!["packages/app/node_modules/dep-a"]
        );
        assert_eq!(
            eval_paths(":root > #shared > #dep-b").await,
            vec!["packages/web/node_modules/dep-b"]
        );
    }

    #[test]
    fn merge_lpm_package_scope_prefers_required_over_optional_regardless_of_order() {
        use crate::commands::manifest_metadata::graph::LpmPackageScope;

        let optional = LpmPackageScope {
            is_optional: Some(true),
            ..Default::default()
        };
        let required = LpmPackageScope {
            is_optional: Some(false),
            ..Default::default()
        };
        let unknown = LpmPackageScope::default();

        assert_eq!(
            merge_lpm_package_scope(optional, required).is_optional,
            Some(false)
        );
        assert_eq!(
            merge_lpm_package_scope(required, optional).is_optional,
            Some(false)
        );
        assert_eq!(
            merge_lpm_package_scope(optional, unknown).is_optional,
            Some(true)
        );
        assert_eq!(
            merge_lpm_package_scope(unknown, optional).is_optional,
            Some(true)
        );
        assert_eq!(merge_lpm_package_scope(unknown, unknown).is_optional, None);
    }

    #[tokio::test]
    async fn workspace_query_optional_scope_treats_deduplicated_package_as_required_when_any_member_requires_it()
     {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let opt_dir = ws_root.join("packages/a-opt");
        let req_dir = ws_root.join("packages/b-req");
        std::fs::create_dir_all(&opt_dir).unwrap();
        std::fs::create_dir_all(&req_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            opt_dir.join("package.json"),
            r#"{"name":"a-opt","version":"1.0.0","optionalDependencies":{"shared-opt":"1.0.0","only-opt":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            req_dir.join("package.json"),
            r#"{"name":"b-req","version":"1.0.0","dependencies":{"shared-opt":"1.0.0"}}"#,
        )
        .unwrap();

        let shared_sri = lpm_store::compute_sri_hash(b"shared-opt@1.0.0");
        let only_opt_sri = lpm_store::compute_sri_hash(b"only-opt@1.0.0");
        let id_shared_a = lpm_common::PackageInstanceId::derive(
            "shared-opt",
            "1.0.0",
            "",
            "node_modules/shared-opt",
        );
        let id_only_opt =
            lpm_common::PackageInstanceId::derive("only-opt", "1.0.0", "", "node_modules/only-opt");
        let id_shared_b = lpm_common::PackageInstanceId::derive(
            "shared-opt",
            "1.0.0",
            "",
            "node_modules/wrapper/node_modules/shared-opt",
        );

        let mut opt_lf = lpm_lockfile::Lockfile::default();
        opt_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        opt_lf.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "shared-opt".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_shared_a),
                integrity: Some(shared_sri.clone()),
                optional: true,
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "only-opt".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_only_opt),
                integrity: Some(only_opt_sri),
                optional: true,
                ..Default::default()
            },
        ];
        opt_lf.root_resolutions.insert(
            "shared-opt".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-opt".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_shared_a),
                source: None,
            },
        );
        opt_lf.root_resolutions.insert(
            "only-opt".into(),
            lpm_lockfile::LockedRootResolution {
                package: "only-opt".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_only_opt),
                source: None,
            },
        );
        let mut opt_imp = lpm_lockfile::ImporterSnapshot::default();
        opt_imp
            .optional_dependencies
            .insert("shared-opt".into(), "1.0.0".into());
        opt_imp
            .optional_dependencies
            .insert("only-opt".into(), "1.0.0".into());
        opt_lf.importers.insert(".".into(), opt_imp);

        let mut req_lf = lpm_lockfile::Lockfile::default();
        req_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        req_lf.packages = vec![lpm_lockfile::LockedPackage {
            name: "shared-opt".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_shared_b),
            integrity: Some(shared_sri),
            optional: false,
            ..Default::default()
        }];
        req_lf.root_resolutions.insert(
            "shared-opt".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-opt".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_shared_b),
                source: None,
            },
        );
        let mut req_imp = lpm_lockfile::ImporterSnapshot::default();
        req_imp
            .dependencies
            .insert("shared-opt".into(), "1.0.0".into());
        req_lf.importers.insert(".".into(), req_imp);

        let mut union_lf = lpm_lockfile::Lockfile::default();
        union_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        union_lf.absorb_importer("packages/a-opt", opt_lf).unwrap();
        union_lf.absorb_importer("packages/b-req", req_lf).unwrap();
        union_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

        let client = RegistryClient::new();
        let selector = parse_query_selector(":optional").unwrap();
        let res = evaluate_project_query_with_inventory(
            &client,
            ws_root,
            &selector,
            QueryEvalOptions {
                keep_omitted_rows: true,
                populate_lpm_dependencies: true,
                include_workspace_members: true,
            },
        )
        .await
        .unwrap();
        res.match_set.require_decided().unwrap();
        let matched: Vec<String> = res
            .matched_indices
            .iter()
            .map(|&idx| res.inventory.discovery.packages[idx].name.clone())
            .collect();
        assert_eq!(matched, vec!["only-opt"]);
    }

    #[tokio::test]
    async fn workspace_query_isolates_member_ambient_peer_from_another_members_direct_dependency() {
        for (direct_importer, ambient_importer) in [
            ("packages/a-direct", "packages/b-ambient"),
            ("packages/b-direct", "packages/a-ambient"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let ws_root = dir.path();
            let direct_dir = ws_root.join(direct_importer);
            let ambient_dir = ws_root.join(ambient_importer);
            std::fs::create_dir_all(&direct_dir).unwrap();
            std::fs::create_dir_all(&ambient_dir).unwrap();
            std::fs::write(
                ws_root.join("package.json"),
                r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
            )
            .unwrap();
            std::fs::write(
                direct_dir.join("package.json"),
                r#"{"name":"direct-app","version":"1.0.0","dependencies":{"react":"18.0.0"}}"#,
            )
            .unwrap();
            std::fs::write(
                ambient_dir.join("package.json"),
                r#"{"name":"ambient-app","version":"1.0.0","devDependencies":{"ui-kit":"1.0.0"}}"#,
            )
            .unwrap();

            let id_react_18 =
                lpm_common::PackageInstanceId::derive("react", "18.0.0", "", "node_modules/react");
            let id_react_19 =
                lpm_common::PackageInstanceId::derive("react", "19.0.0", "", "node_modules/react");
            let id_ui_kit =
                lpm_common::PackageInstanceId::derive("ui-kit", "1.0.0", "", "node_modules/ui-kit");

            let mut direct_lf = lpm_lockfile::Lockfile::default();
            direct_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
            direct_lf.packages = vec![lpm_lockfile::LockedPackage {
                name: "react".into(),
                version: "18.0.0".into(),
                instance_id: Some(id_react_18),
                integrity: Some(lpm_store::compute_sri_hash(b"react@18")),
                ..Default::default()
            }];
            direct_lf.root_resolutions.insert(
                "react".into(),
                lpm_lockfile::LockedRootResolution {
                    package: "react".into(),
                    version: "18.0.0".into(),
                    instance_id: Some(id_react_18),
                    source: None,
                },
            );
            let mut direct_imp = lpm_lockfile::ImporterSnapshot::default();
            direct_imp
                .dependencies
                .insert("react".into(), "18.0.0".into());
            direct_lf.importers.insert(".".into(), direct_imp);

            let mut ambient_lf = lpm_lockfile::Lockfile::default();
            ambient_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
            ambient_lf.packages = vec![
                lpm_lockfile::LockedPackage {
                    name: "ui-kit".into(),
                    version: "1.0.0".into(),
                    instance_id: Some(id_ui_kit),
                    integrity: Some(lpm_store::compute_sri_hash(b"ui-kit@1")),
                    peer_edges: vec![lpm_common::PeerEdge {
                        local_name: "react".into(),
                        target_name: "react".into(),
                        target_version: "19.0.0".into(),
                        target_wrapper_id: None,
                        optional: false,
                    }],
                    peer_targets: std::collections::BTreeMap::from([("react".into(), id_react_19)]),
                    ..Default::default()
                },
                lpm_lockfile::LockedPackage {
                    name: "react".into(),
                    version: "19.0.0".into(),
                    instance_id: Some(id_react_19),
                    integrity: Some(lpm_store::compute_sri_hash(b"react@19")),
                    ..Default::default()
                },
            ];
            ambient_lf.root_resolutions.insert(
                "ui-kit".into(),
                lpm_lockfile::LockedRootResolution {
                    package: "ui-kit".into(),
                    version: "1.0.0".into(),
                    instance_id: Some(id_ui_kit),
                    source: None,
                },
            );
            ambient_lf.root_resolutions.insert(
                "react".into(),
                lpm_lockfile::LockedRootResolution {
                    package: "react".into(),
                    version: "19.0.0".into(),
                    instance_id: Some(id_react_19),
                    source: None,
                },
            );
            ambient_lf.ambient_peer_installs.push("react".into());
            let mut ambient_imp = lpm_lockfile::ImporterSnapshot::default();
            ambient_imp
                .dev_dependencies
                .insert("ui-kit".into(), "1.0.0".into());
            ambient_lf.importers.insert(".".into(), ambient_imp);

            let mut union_lf = lpm_lockfile::Lockfile::default();
            union_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
            union_lf
                .absorb_importer(direct_importer, direct_lf)
                .unwrap();
            union_lf
                .absorb_importer(ambient_importer, ambient_lf)
                .unwrap();
            union_lf.write_all(&ws_root.join("lpm.lock")).unwrap();

            let client = RegistryClient::new();
            let eval_coords = |raw: &str| {
                let client = client.clone_with_config();
                let ws_root = ws_root.to_path_buf();
                let raw = raw.to_string();
                async move {
                    let selector = parse_query_selector(&raw).unwrap();
                    let res = evaluate_project_query_with_inventory(
                        &client,
                        &ws_root,
                        &selector,
                        QueryEvalOptions {
                            keep_omitted_rows: true,
                            populate_lpm_dependencies: true,
                            include_workspace_members: true,
                        },
                    )
                    .await
                    .unwrap();
                    res.match_set.require_decided().unwrap();
                    let mut matched: Vec<String> = res
                        .matched_indices
                        .iter()
                        .map(|&idx| {
                            let p = &res.inventory.discovery.packages[idx];
                            format!("{}@{}", p.name, p.version)
                        })
                        .collect();
                    matched.sort();
                    matched
                }
            };

            assert_eq!(
                eval_coords(":peer").await,
                vec!["react@19.0.0"],
                "ordering ({direct_importer}, {ambient_importer}) must not mark react@18 as :peer"
            );
            assert_eq!(
                eval_coords(":prod").await,
                vec!["react@18.0.0"],
                "ordering ({direct_importer}, {ambient_importer}) must keep react@18 :prod and react@19 :dev"
            );
            assert_eq!(
                eval_coords(":dev").await,
                vec!["react@19.0.0", "ui-kit@1.0.0"],
                "ordering ({direct_importer}, {ambient_importer}) must not promote dev ambient peer react@19 to :prod"
            );
        }
    }

    #[test]
    fn query_match_set_normalizes_relative_local_sources_across_member_depths() {
        let id = lpm_common::PackageInstanceId::derive("shared-local", "1.0.0", "directory", "1");
        let match_set = QueryMatchSet {
            selector: "*".into(),
            matched: vec![MatchedPackageIdentity {
                name: "shared-local".into(),
                version: "1.0.0".into(),
                path: "packages/a/node_modules/shared-local".into(),
                local_source_dir: None,
                source: Some("directory+shared".into()),
                integrity: None,
                instance_id: Some(id),
            }],
            undecided_count: 0,
            instance_to_index: HashMap::from([(id, 0)]),
            indices_by_name: HashMap::from([("shared-local".into(), vec![0])]),
            ambiguous_artifact_keys: HashSet::new(),
        };

        let lp_a = lpm_lockfile::LockedPackage {
            name: "shared-local".into(),
            version: "1.0.0".into(),
            source: Some("directory+../../shared".into()),
            instance_id: Some(id),
            ..Default::default()
        };
        let lp_b = lpm_lockfile::LockedPackage {
            name: "shared-local".into(),
            version: "1.0.0".into(),
            source: Some("directory+../../../shared".into()),
            instance_id: Some(id),
            ..Default::default()
        };
        let lp_other = lpm_lockfile::LockedPackage {
            name: "shared-local".into(),
            version: "1.0.0".into(),
            source: Some("directory+../../other".into()),
            instance_id: Some(id),
            ..Default::default()
        };

        assert!(match_set.matches_locked_package_for_importer(&lp_a, Some(id), "packages/a"));
        assert!(match_set.matches_locked_package_for_importer(&lp_b, Some(id), "apps/web/sub"));
        assert!(!match_set.matches_locked_package_for_importer(&lp_other, Some(id), "packages/a"));
    }

    #[tokio::test]
    async fn query_age_hydration_preserves_source_identity_and_checks_lpm_origin() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/shared-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "shared-pkg",
                "time": { "1.0.0": "2020-01-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;

        let project = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "NPM_CONFIG_USERCONFIG",
            project.path().join("empty.npmrc").as_os_str().to_owned(),
        )]);
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"age-source-test","version":"1.0.0"}"#,
        )
        .unwrap();

        let id_pub = lpm_common::PackageInstanceId::derive(
            "shared-pkg",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "pub",
        );
        let id_private = lpm_common::PackageInstanceId::derive(
            "shared-pkg",
            "1.0.0",
            "registry+https://private.example.com",
            "priv",
        );
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "shared-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(id_pub),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "shared-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://private.example.com".into()),
            instance_id: Some(id_private),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "shared-pkg".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-pkg".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_pub),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );
        lf.root_resolutions.insert(
            "shared-pkg-priv".into(),
            lpm_lockfile::LockedRootResolution {
                package: "shared-pkg".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_private),
                source: Some("registry+https://private.example.com".into()),
            },
        );
        lf.write_all(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);

        let selector = parse_query_selector(":age(>365d)").unwrap();
        let res = evaluate_project_query_with_inventory(
            &client,
            project.path(),
            &selector,
            QueryEvalOptions {
                keep_omitted_rows: true,
                populate_lpm_dependencies: false,
                include_workspace_members: false,
            },
        )
        .await
        .unwrap();

        let matched_sources: Vec<Option<String>> = res
            .match_set
            .matched
            .iter()
            .map(|m| m.source.clone())
            .collect();
        assert_eq!(
            matched_sources,
            vec![Some("registry+https://registry.npmjs.org".to_string())],
            "public npm publish time must NEVER attach to a private instance with the same (name, version)"
        );
        assert_eq!(
            res.match_set.undecided_count, 1,
            "private instance must remain undecided"
        );

        // Also verify `hydrate_query_publish_times` enforces `is_lpm_registry_origin`
        // for `@lpm.dev/` packages and fetches allowed LPM packages concurrently.
        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.good"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "@lpm.dev/acme.good",
                "versions": { "1.0.0": { "name": "@lpm.dev/acme.good", "version": "1.0.0" } },
                "time": { "1.0.0": "2020-01-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;

        let mut origin_lf = lpm_lockfile::Lockfile::default();
        let good_src = format!("registry+{}", server.uri());
        let evil_src = "registry+https://evil.example.com".to_string();
        origin_lf.packages.push(lpm_lockfile::LockedPackage {
            name: "@lpm.dev/acme.good".into(),
            version: "1.0.0".into(),
            source: Some(good_src.clone()),
            ..Default::default()
        });
        origin_lf.packages.push(lpm_lockfile::LockedPackage {
            name: "@lpm.dev/acme.evil".into(),
            version: "1.0.0".into(),
            source: Some(evil_src.clone()),
            ..Default::default()
        });
        let hydrated = hydrate_lockfile_publish_times(&client, project.path(), &origin_lf, true)
            .await
            .unwrap();
        assert!(
            hydrated.published_at_secs.contains_key(&(
                good_src,
                "@lpm.dev/acme.good".to_string(),
                "1.0.0".to_string(),
            )),
            "allowed LPM registry origin must hydrate"
        );
        assert!(
            !hydrated.published_at_secs.contains_key(&(
                evil_src.clone(),
                "@lpm.dev/acme.evil".to_string(),
                "1.0.0".to_string(),
            )) && !hydrated.unavailable_reasons.contains_key(&(
                evil_src,
                "@lpm.dev/acme.evil".to_string(),
                "1.0.0".to_string(),
            )),
            "foreign-origin @lpm.dev package must not be queried at all"
        );
    }

    #[tokio::test]
    async fn query_age_hydration_propagates_npmrc_tls_context_errors() {
        let project = tempfile::tempdir().unwrap();
        let user_npmrc = project.path().join("user.npmrc");
        std::fs::write(&user_npmrc, "cafile=/nonexistent/path/to/ca-bundle.pem\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "NPM_CONFIG_USERCONFIG",
            user_npmrc.as_os_str().to_owned(),
        )]);
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"age-tls-err","version":"1.0.0"}"#,
        )
        .unwrap();

        let id_pub = lpm_common::PackageInstanceId::derive(
            "left-pad",
            "1.3.0",
            "registry+https://registry.npmjs.org",
            "pub",
        );
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "left-pad".into(),
            version: "1.3.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(id_pub),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "left-pad".into(),
            lpm_lockfile::LockedRootResolution {
                package: "left-pad".into(),
                version: "1.3.0".into(),
                instance_id: Some(id_pub),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );
        lf.write_all(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let client = RegistryClient::new().with_cache_dir(None);
        let selector = parse_query_selector(":age(>30d)").unwrap();
        let err = match evaluate_project_query_with_inventory(
            &client,
            project.path(),
            &selector,
            QueryEvalOptions {
                keep_omitted_rows: true,
                populate_lpm_dependencies: false,
                include_workspace_members: false,
            },
        )
        .await
        {
            Ok(_) => panic!("broken .npmrc cafile must propagate instead of falling back silently"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("ca-bundle.pem")
                || err.to_string().to_lowercase().contains("cafile")
                || err.to_string().to_lowercase().contains("tls"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn query_age_hydration_propagates_lpm_metadata_fetch_errors() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.down"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let project = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "NPM_CONFIG_USERCONFIG",
            project.path().join("empty.npmrc").as_os_str().to_owned(),
        )]);
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"age-lpm-err","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "@lpm.dev/acme.down".into(),
            version: "1.0.0".into(),
            source: Some(format!("registry+{}", server.uri())),
            ..Default::default()
        });
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None);
        let result = hydrate_lockfile_publish_times(&client, project.path(), &lf, true).await;
        assert!(
            result.is_err(),
            "HTTP 503 on @lpm.dev metadata hydration must propagate instead of swallowing into undecided"
        );
    }
}
