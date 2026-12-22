//! `lpm workspace check [--against <base-sha>] [--json]` — built-in,
//! tamper-resistant workspace governance verification.
//!
//! Always operates on the complete workspace (ignores worktree focus).
//! Enforces:
//! - `[workspace.rules] singletons` (verify-only across `lpm.lock` + workspace members:
//!   version, peer-context `instance_id`, and source identity)
//! - `[workspace.rules] no-circular-workspace-deps` (`"error" | "warn" | "off"`)
//! - `[[workspace.boundaries]]` across manifest edges and all 4 AST edge classes
//!   (bare imports, relative `../../` escapes, `#imports`, `tsconfig.json` `paths`,
//!   and `export ... from` / `export * from` re-exports)
//! - `--against <base-sha>`: TOCTOU-free git blob reader evaluating BOTH
//!   `check(H, P_base)` AND `diff(P_base, P_head)` so policy weakening is caught
//!   even when `check(H, P_head)` passes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use globset::{Glob, GlobMatcher};
use lpm_ast::edges::{
    EdgeResolutionVia, MemberEdgeScan, ModuleEdgeKind, WorkspaceEdgeTarget, resolve_edge_targets,
    scan_member_edges_checked,
};
use lpm_cli_config::project_config::{
    ProjectConfig, WorkspaceBoundaryProjectRule, WorkspaceRuleSeverity, load_project_config_dir,
    parse_project_config_str,
};
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_task::graph::WorkspaceGraph;
use rayon::prelude::*;

use crate::install_ui;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WorkspaceCheckReport {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    pub workspace_wide: bool,
    pub focus: crate::workspace_focus::WorkspaceFocusEnvelope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub against: Option<AgainstSummary>,
    pub rules_evaluated: RulesEvaluatedSummary,
    pub singleton_violations: Vec<SingletonViolation>,
    pub circular_violations: Vec<CircularDependencyViolation>,
    pub boundary_violations: Vec<BoundaryViolation>,
    pub policy_tampering: Vec<PolicyTamperingFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<GovernanceRemediation>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AgainstSummary {
    pub base_ref: String,
    pub base_commit: String,
    pub base_lpm_toml_present: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RulesEvaluatedSummary {
    pub singletons: usize,
    pub no_circular_workspace_deps: &'static str,
    pub boundaries: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SingletonInstanceDetail {
    pub version: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_context_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peer_edges: Vec<String>,
    pub importers: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SingletonViolation {
    pub package: String,
    pub severity: GovernanceSeverity,
    pub policy_source: &'static str,
    pub split_kinds: Vec<&'static str>,
    pub instances: Vec<SingletonInstanceDetail>,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CircularDependencyViolation {
    pub severity: GovernanceSeverity,
    pub policy_source: &'static str,
    pub cycle: Vec<String>,
    pub cycle_paths: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct BoundaryViolation {
    pub severity: GovernanceSeverity,
    pub policy_source: &'static str,
    pub rule_from: String,
    pub matched_deny: String,
    pub from_member: String,
    pub from_path: String,
    pub source_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub edge_class: &'static str,
    pub specifier: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct PolicyTamperingFinding {
    pub code: &'static str,
    pub rule: &'static str,
    pub detail: String,
    pub base_value: String,
    pub head_value: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GovernanceRemediation {
    pub actor: &'static str,
    pub summary: String,
    pub command: String,
}

#[derive(Debug, Clone)]
struct EffectiveGovernancePolicy {
    singletons: BTreeSet<String>,
    no_circular_workspace_deps: WorkspaceRuleSeverity,
    boundaries: Vec<WorkspaceBoundaryProjectRule>,
}

impl EffectiveGovernancePolicy {
    fn from_config(config: Option<&ProjectConfig>) -> Self {
        let Some(ws) = config.and_then(|c| c.workspace.as_ref()) else {
            return Self {
                singletons: BTreeSet::new(),
                no_circular_workspace_deps: WorkspaceRuleSeverity::Off,
                boundaries: Vec::new(),
            };
        };
        let singletons = ws
            .rules
            .as_ref()
            .and_then(|r| r.singletons.as_ref())
            .map(|list| {
                list.iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let no_circular_workspace_deps = ws
            .rules
            .as_ref()
            .and_then(|r| r.no_circular_workspace_deps)
            .unwrap_or(WorkspaceRuleSeverity::Off);
        let boundaries = ws.boundaries.clone().unwrap_or_default();
        Self {
            singletons,
            no_circular_workspace_deps,
            boundaries,
        }
    }

    fn normalized_boundary_pairs(&self) -> BTreeSet<(String, String)> {
        let mut pairs = BTreeSet::new();
        for rule in &self.boundaries {
            let from = normalize_glob_str(&rule.from);
            for deny in &rule.deny {
                pairs.insert((from.clone(), normalize_glob_str(deny)));
            }
        }
        pairs
    }
}

pub fn run_check(cwd: &Path, against: Option<&str>, json_output: bool) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. `lpm workspace check` requires a monorepo workspace."
                    .to_string(),
            )
        })?;

    let report = evaluate_workspace_check(&workspace, against)?;

    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print_human_check(&report);
    }

    if !report.success {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

pub fn evaluate_workspace_check(
    workspace: &lpm_workspace::Workspace,
    against: Option<&str>,
) -> Result<WorkspaceCheckReport, LpmError> {
    let canonical_root = workspace.root.canonicalize().map_err(LpmError::Io)?;
    let graph = WorkspaceGraph::from_workspace(workspace);
    let focus = crate::workspace_focus::resolve_workspace_focus(workspace, &graph)?;

    let head_config = load_project_config_dir(&workspace.root)?;
    let head_policy = EffectiveGovernancePolicy::from_config(head_config.as_ref());

    let (against_summary, base_policy) = match against {
        Some(base_ref) => {
            let (summary, base_cfg) = load_baseline_project_config(&canonical_root, base_ref)?;
            let policy = EffectiveGovernancePolicy::from_config(base_cfg.as_ref());
            (Some(summary), Some(policy))
        }
        None => (None, None),
    };

    let member_rel_dirs: Vec<String> = workspace
        .members
        .iter()
        .map(|m| relative_posix_path(&canonical_root, &m.path))
        .collect();
    let member_names: Vec<String> = graph.members.iter().map(|m| m.name.clone()).collect();

    // 1. Evaluate policy diff `diff(P_base, P_head)` when `--against` is set.
    let policy_tampering = match base_policy.as_ref() {
        Some(base) => {
            diff_governance_policies(base, &head_policy, &member_rel_dirs, &member_names)?
        }
        None => Vec::new(),
    };

    // 2. Merge rules from P_base and P_head so we evaluate BOTH `check(H, P_base)`
    //    and `check(H, P_head)` in a single pass while tracking `policy_source`.
    let mut singleton_sources: BTreeMap<String, &'static str> = BTreeMap::new();
    for pkg in &head_policy.singletons {
        singleton_sources.insert(pkg.clone(), "head");
    }
    if let Some(base) = base_policy.as_ref() {
        for pkg in &base.singletons {
            singleton_sources
                .entry(pkg.clone())
                .and_modify(|src| *src = "both")
                .or_insert("base");
        }
    }

    let (effective_circular_sev, circular_source) = match base_policy.as_ref() {
        Some(base) => {
            let base_sev = base.no_circular_workspace_deps;
            let head_sev = head_policy.no_circular_workspace_deps;
            if base_sev == head_sev {
                (head_sev, "both")
            } else if base_sev > head_sev {
                (base_sev, "base")
            } else {
                (head_sev, "head")
            }
        }
        None => (head_policy.no_circular_workspace_deps, "head"),
    };

    let merged_boundaries = merge_boundary_rules(base_policy.as_ref(), &head_policy);

    // 3. Evaluate singletons (verify-only across lockfile + workspace members).
    let singleton_violations = check_singletons(workspace, &singleton_sources)?;

    // 4. Evaluate circular workspace dependencies (global graph + link:/file:).
    let circular_violations = if effective_circular_sev != WorkspaceRuleSeverity::Off {
        check_circular_workspace_deps(
            workspace,
            &canonical_root,
            &graph,
            &member_rel_dirs,
            effective_circular_sev,
            circular_source,
        )
    } else {
        Vec::new()
    };

    // 5. Evaluate `[[workspace.boundaries]]` across manifest + 4 AST edge classes.
    let boundary_violations = if !merged_boundaries.is_empty() {
        check_boundaries(
            workspace,
            &canonical_root,
            &member_rel_dirs,
            &member_names,
            &merged_boundaries,
        )?
    } else {
        Vec::new()
    };

    let has_errors = !policy_tampering.is_empty()
        || singleton_violations
            .iter()
            .any(|v| v.severity == GovernanceSeverity::Error)
        || circular_violations
            .iter()
            .any(|v| v.severity == GovernanceSeverity::Error)
        || boundary_violations
            .iter()
            .any(|v| v.severity == GovernanceSeverity::Error);

    let (error_code, error, remediation) = if !policy_tampering.is_empty() {
        let base_ref = against.unwrap_or("HEAD");
        (
            Some("policy_tampering"),
            Some(format!(
                "workspace governance policy in lpm.toml was weakened relative to `{base_ref}` ({} tampering finding(s))",
                policy_tampering.len()
            )),
            Some(GovernanceRemediation {
                actor: "human",
                summary: format!(
                    "Restore the baseline governance rules from `{base_ref}` or obtain independent human review for policy changes."
                ),
                command: format!("git diff {base_ref} -- lpm.toml"),
            }),
        )
    } else if has_errors {
        let total = singleton_violations
            .iter()
            .filter(|v| v.severity == GovernanceSeverity::Error)
            .count()
            + circular_violations
                .iter()
                .filter(|v| v.severity == GovernanceSeverity::Error)
                .count()
            + boundary_violations
                .iter()
                .filter(|v| v.severity == GovernanceSeverity::Error)
                .count();
        (
            Some("workspace_governance_failed"),
            Some(format!(
                "workspace governance check failed with {total} error(s)"
            )),
            Some(GovernanceRemediation {
                actor: "agent",
                summary: "Fix the reported singleton, cycle, or boundary violations without loosening lpm.toml.".to_string(),
                command: "lpm workspace check --json".to_string(),
            }),
        )
    } else {
        (None, None, None)
    };

    Ok(WorkspaceCheckReport {
        success: !has_errors,
        error,
        error_code,
        workspace_wide: true,
        focus: focus.to_envelope(),
        against: against_summary,
        rules_evaluated: RulesEvaluatedSummary {
            singletons: singleton_sources.len(),
            no_circular_workspace_deps: effective_circular_sev.as_str(),
            boundaries: merged_boundaries.len(),
        },
        singleton_violations,
        circular_violations,
        boundary_violations,
        policy_tampering,
        remediation,
    })
}

/// Format a concise summary of a failed governance check for `lpm verify`.
pub fn format_compact_governance_failure(report: &WorkspaceCheckReport) -> String {
    let mut lines = Vec::new();
    for t in &report.policy_tampering {
        lines.push(format!("[policy_tampering] {}: {}", t.code, t.detail));
    }
    for v in &report.singleton_violations {
        if v.severity == GovernanceSeverity::Error {
            lines.push(format!("[singleton] {}: {}", v.package, v.message));
        }
    }
    for v in &report.circular_violations {
        if v.severity == GovernanceSeverity::Error {
            lines.push(format!("[circular] {}", v.message));
        }
    }
    for v in &report.boundary_violations {
        if v.severity == GovernanceSeverity::Error {
            let loc = match v.line {
                Some(line) => format!("{}:{line}", v.source_file),
                None => v.source_file.clone(),
            };
            lines.push(format!(
                "[boundary] {loc}: {} ({}) -> {} denied by `from = \"{}\"` / `deny = [\"{}\"]`",
                v.from_member, v.edge_class, v.target, v.rule_from, v.matched_deny
            ));
        }
    }
    if lines.len() > 25 {
        let extra = lines.len() - 25;
        lines.truncate(25);
        lines.push(format!("... and {extra} more governance violation(s)"));
    }
    lines.join("\n")
}

// ─── Pillar A: Verify-Only Singletons ──────────────────────────────

fn check_singletons(
    workspace: &lpm_workspace::Workspace,
    singleton_sources: &BTreeMap<String, &'static str>,
) -> Result<Vec<SingletonViolation>, LpmError> {
    if singleton_sources.is_empty() {
        return Ok(Vec::new());
    }

    let lock_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !lock_path.is_file() {
        let mut violations = Vec::new();
        for (pkg, &policy_source) in singleton_sources {
            violations.push(SingletonViolation {
                package: pkg.clone(),
                severity: GovernanceSeverity::Error,
                policy_source,
                split_kinds: vec!["missing_lockfile"],
                instances: Vec::new(),
                message: format!(
                    "cannot verify singleton `{pkg}` because `{}` does not exist at workspace root",
                    lpm_lockfile::LOCKFILE_NAME
                ),
                remediation: "Run `lpm install` to generate lpm.lock before running workspace governance checks.".to_string(),
            });
        }
        return Ok(violations);
    }

    let lockfile = lpm_lockfile::Lockfile::read_shared(&lock_path).map_err(|err| {
        LpmError::Lockfile(format!(
            "failed to read {} for singleton verification: {err}",
            lock_path.display()
        ))
    })?;

    // Map each workspace_packages key -> sorted importers that reference it.
    let mut importers_by_pkg_key: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for (importer_path, snapshot) in &lockfile.importers {
        for key in &snapshot.locked_packages {
            importers_by_pkg_key
                .entry(key.as_str())
                .or_default()
                .insert(importer_path.clone());
        }
    }

    // Collect workspace members by package name to detect workspace-vs-registry source splits.
    let mut local_members_by_name: HashMap<&str, Vec<(String, String)>> = HashMap::new();
    let canonical_root = workspace
        .root
        .canonicalize()
        .unwrap_or_else(|_| workspace.root.clone());
    for member in &workspace.members {
        if let Some(name) = member.package.name.as_deref() {
            let ver = member
                .package
                .version
                .clone()
                .unwrap_or_else(|| "0.0.0".to_string());
            let rel = relative_posix_path(&canonical_root, &member.path);
            local_members_by_name
                .entry(name)
                .or_default()
                .push((ver, rel));
        }
    }

    let mut violations = Vec::new();
    for (singleton_name, &policy_source) in singleton_sources {
        // Key: (version, source_identity, peer_context_id)
        type InstanceKey = (String, String, Option<String>);
        let mut groups: BTreeMap<InstanceKey, (BTreeSet<String>, BTreeSet<String>)> =
            BTreeMap::new();

        if !lockfile.workspace_packages.is_empty() {
            for (pkg_key, locked) in &lockfile.workspace_packages {
                if locked.name != *singleton_name {
                    continue;
                }
                let source = locked
                    .source
                    .clone()
                    .unwrap_or_else(|| "registry".to_string());
                let peer_ctx = locked.instance_id.map(|id| id.to_string());
                let entry = groups
                    .entry((locked.version.clone(), source, peer_ctx))
                    .or_default();
                for pe in &locked.peer_edges {
                    entry
                        .0
                        .insert(format!("{}@{}", pe.target_name, pe.target_version));
                }
                if let Some(importers) = importers_by_pkg_key.get(pkg_key.as_str()) {
                    entry.1.extend(importers.iter().cloned());
                } else {
                    entry.1.insert(".".to_string());
                }
            }
        } else {
            for locked in &lockfile.packages {
                if locked.name != *singleton_name {
                    continue;
                }
                let source = locked
                    .source
                    .clone()
                    .unwrap_or_else(|| "registry".to_string());
                let peer_ctx = locked.instance_id.map(|id| id.to_string());
                let entry = groups
                    .entry((locked.version.clone(), source, peer_ctx))
                    .or_default();
                for pe in &locked.peer_edges {
                    entry
                        .0
                        .insert(format!("{}@{}", pe.target_name, pe.target_version));
                }
                entry.1.insert(".".to_string());
            }
        }

        if let Some(local_members) = local_members_by_name.get(singleton_name.as_str()) {
            for (ver, rel) in local_members {
                let entry = groups
                    .entry((ver.clone(), format!("workspace:{rel}"), None))
                    .or_default();
                entry.1.insert(rel.clone());
            }
        }

        if groups.len() <= 1 {
            continue;
        }

        let distinct_versions: BTreeSet<&str> = groups.keys().map(|(v, _, _)| v.as_str()).collect();
        let distinct_sources: BTreeSet<&str> = groups.keys().map(|(_, s, _)| s.as_str()).collect();
        let distinct_peers: BTreeSet<Option<&str>> =
            groups.keys().map(|(_, _, p)| p.as_deref()).collect();

        let mut split_kinds = Vec::new();
        if distinct_versions.len() > 1 {
            split_kinds.push("version");
        }
        if distinct_sources.len() > 1 {
            split_kinds.push("source_identity");
        }
        if distinct_peers.len() > 1 || split_kinds.is_empty() {
            split_kinds.push("peer_context");
        }

        let preferred_version = distinct_versions
            .iter()
            .max_by(|a, b| compare_versions_best_effort(a, b))
            .copied()
            .unwrap_or("latest")
            .to_owned();

        let instances: Vec<SingletonInstanceDetail> = groups
            .into_iter()
            .map(
                |((version, source, peer_context_id), (peer_edges, importers))| {
                    SingletonInstanceDetail {
                        version,
                        source,
                        peer_context_id,
                        peer_edges: peer_edges.into_iter().collect(),
                        importers: importers.into_iter().collect(),
                    }
                },
            )
            .collect();

        let summary_instances = instances
            .iter()
            .map(|inst| match &inst.peer_context_id {
                Some(ctx) => format!(
                    "{} ({}, ctx:{})",
                    inst.version,
                    inst.source,
                    &ctx[..ctx.len().min(12)]
                ),
                None => format!("{} ({})", inst.version, inst.source),
            })
            .collect::<Vec<_>>()
            .join(", ");

        violations.push(SingletonViolation {
            package: singleton_name.clone(),
            severity: GovernanceSeverity::Error,
            policy_source,
            split_kinds: split_kinds.clone(),
            instances,
            message: format!(
                "singleton `{singleton_name}` resolved to multiple instances ({}): {summary_instances}",
                split_kinds.join(" + ")
            ),
            remediation: format!(
                "Pin `{singleton_name}` to \"{preferred_version}\" via root `package.json` `overrides` or `catalog` and run `lpm install`."
            ),
        });
    }

    Ok(violations)
}

fn compare_versions_best_effort(a: &str, b: &str) -> std::cmp::Ordering {
    match (lpm_semver::Version::parse(a), lpm_semver::Version::parse(b)) {
        (Ok(va), Ok(vb)) => va.cmp(&vb),
        _ => a.cmp(b),
    }
}

// ─── Pillar B: Circular Workspace Dependencies ─────────────────────

fn check_circular_workspace_deps(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    graph: &WorkspaceGraph,
    member_rel_dirs: &[String],
    severity: WorkspaceRuleSeverity,
    policy_source: &'static str,
) -> Vec<CircularDependencyViolation> {
    let n = workspace.members.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (idx, deps) in graph.edges.iter().enumerate() {
        adj[idx].extend(deps.iter().copied());
    }
    add_local_path_manifest_forward_edges(workspace, canonical_root, member_rel_dirs, &mut adj);

    let sccs = tarjan_sccs(&adj);
    let mut cycles: Vec<Vec<usize>> = Vec::new();
    for mut scc in sccs {
        if scc.len() == 1 {
            let v = scc[0];
            if adj[v].contains(&v) {
                cycles.push(vec![v, v]);
            }
            continue;
        }
        scc.sort_by(|&a, &b| member_rel_dirs[a].cmp(&member_rel_dirs[b]));
        let scc_set: HashSet<usize> = scc.iter().copied().collect();
        let start = scc[0];
        if let Some(cycle) = shortest_cycle_in_scc(start, &adj, &scc_set) {
            cycles.push(cycle);
        }
    }

    cycles.sort_by(|a, b| {
        let ka: Vec<&str> = a.iter().map(|&i| member_rel_dirs[i].as_str()).collect();
        let kb: Vec<&str> = b.iter().map(|&i| member_rel_dirs[i].as_str()).collect();
        ka.cmp(&kb)
    });

    let sev = match severity {
        WorkspaceRuleSeverity::Error => GovernanceSeverity::Error,
        WorkspaceRuleSeverity::Warn => GovernanceSeverity::Warning,
        WorkspaceRuleSeverity::Off => return Vec::new(),
    };

    cycles
        .into_iter()
        .map(|indices| {
            let cycle: Vec<String> = indices
                .iter()
                .map(|&i| graph.members[i].name.clone())
                .collect();
            let cycle_paths: Vec<String> = indices
                .iter()
                .map(|&i| member_rel_dirs[i].clone())
                .collect();
            let message = format!("circular workspace dependency: {}", cycle.join(" -> "));
            CircularDependencyViolation {
                severity: sev,
                policy_source,
                cycle,
                cycle_paths,
                message,
            }
        })
        .collect()
}

fn tarjan_sccs(adj: &[BTreeSet<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [BTreeSet<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        out: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap_or(usize::MAX));
            }
        }

        if st.lowlink[v] == st.indices[v].unwrap_or(usize::MAX) {
            let mut scc = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                scc.push(w);
                if w == v {
                    break;
                }
            }
            st.out.push(scc);
        }
    }

    let n = adj.len();
    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        out: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }
    st.out
}

fn shortest_cycle_in_scc(
    start: usize,
    adj: &[BTreeSet<usize>],
    scc_set: &HashSet<usize>,
) -> Option<Vec<usize>> {
    let mut parent: HashMap<usize, usize> = HashMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    for &next in &adj[start] {
        if !scc_set.contains(&next) {
            continue;
        }
        if next == start {
            return Some(vec![start, start]);
        }
        parent.insert(next, start);
        queue.push_back(next);
    }
    while let Some(cur) = queue.pop_front() {
        for &next in &adj[cur] {
            if !scc_set.contains(&next) {
                continue;
            }
            if next == start {
                let mut path = vec![start, cur];
                let mut trace = cur;
                while let Some(&prev) = parent.get(&trace) {
                    path.push(prev);
                    if prev == start {
                        break;
                    }
                    trace = prev;
                }
                path.reverse();
                return Some(path);
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = parent.entry(next) {
                slot.insert(cur);
                queue.push_back(next);
            }
        }
    }
    None
}

// ─── Pillar C: Glob-Based `[[workspace.boundaries]]` ───────────────

struct MergedBoundaryRule {
    from_raw: String,
    deny_raw: String,
    policy_source: &'static str,
}

fn merge_boundary_rules(
    base: Option<&EffectiveGovernancePolicy>,
    head: &EffectiveGovernancePolicy,
) -> Vec<MergedBoundaryRule> {
    let mut map: BTreeMap<(String, String), &'static str> = BTreeMap::new();
    for (from, deny) in head.normalized_boundary_pairs() {
        map.insert((from, deny), "head");
    }
    if let Some(base) = base {
        for (from, deny) in base.normalized_boundary_pairs() {
            map.entry((from, deny))
                .and_modify(|src| *src = "both")
                .or_insert("base");
        }
    }
    map.into_iter()
        .map(|((from_raw, deny_raw), policy_source)| MergedBoundaryRule {
            from_raw,
            deny_raw,
            policy_source,
        })
        .collect()
}

struct CompiledBoundaryRule<'a> {
    from_raw: &'a str,
    deny_raw: &'a str,
    policy_source: &'static str,
    from_matcher: GlobMatcher,
    deny_matcher: GlobMatcher,
}

impl CompiledBoundaryRule<'_> {
    fn matches_member(&self, matcher: &GlobMatcher, rel_dir: &str, pkg_name: &str) -> bool {
        matcher.is_match(rel_dir) || matcher.is_match(pkg_name)
    }

    fn matches_workspace_path(&self, ws_path: &str) -> bool {
        if self.deny_matcher.is_match(ws_path) {
            return true;
        }
        let mut cursor = ws_path;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            if self.deny_matcher.is_match(parent) {
                return true;
            }
            cursor = parent;
        }
        false
    }
}

fn compile_glob_matcher(raw: &str) -> Result<GlobMatcher, LpmError> {
    let norm = normalize_glob_str(raw);
    Glob::new(&norm)
        .map(|g| g.compile_matcher())
        .map_err(|err| LpmError::Config(format!("invalid workspace boundary glob `{raw}`: {err}")))
}

fn normalize_glob_str(raw: &str) -> String {
    raw.trim()
        .strip_prefix("./")
        .unwrap_or_else(|| raw.trim())
        .trim_end_matches('/')
        .to_owned()
}

fn check_boundaries(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    member_rel_dirs: &[String],
    member_names: &[String],
    merged_rules: &[MergedBoundaryRule],
) -> Result<Vec<BoundaryViolation>, LpmError> {
    let compiled: Vec<CompiledBoundaryRule<'_>> = merged_rules
        .iter()
        .map(|rule| {
            Ok(CompiledBoundaryRule {
                from_raw: &rule.from_raw,
                deny_raw: &rule.deny_raw,
                policy_source: rule.policy_source,
                from_matcher: compile_glob_matcher(&rule.from_raw)?,
                deny_matcher: compile_glob_matcher(&rule.deny_raw)?,
            })
        })
        .collect::<Result<Vec<_>, LpmError>>()?;

    let member_by_name: HashMap<&str, usize> = member_names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let member_by_dir: HashMap<&str, usize> = member_rel_dirs
        .iter()
        .enumerate()
        .map(|(i, d)| (d.as_str(), i))
        .collect();

    // Determine which members match at least one `from` boundary rule so we ONLY
    // AST-scan governed members.
    let mut rules_by_member: Vec<Vec<usize>> = vec![Vec::new(); workspace.members.len()];
    let mut governed_members: Vec<usize> = Vec::new();
    for (m_idx, (rel_dir, name)) in member_rel_dirs.iter().zip(member_names.iter()).enumerate() {
        for (r_idx, rule) in compiled.iter().enumerate() {
            if rule.matches_member(&rule.from_matcher, rel_dir, name) {
                rules_by_member[m_idx].push(r_idx);
            }
        }
        if !rules_by_member[m_idx].is_empty() {
            governed_members.push(m_idx);
        }
    }

    if governed_members.is_empty() {
        return Ok(Vec::new());
    }

    // Parallel AST 4-edge scan over governed members only (backed by LPMSIE01 cache).
    let scans: HashMap<usize, MemberEdgeScan> = if governed_members.len() >= 4 {
        governed_members
            .par_iter()
            .map(|&m_idx| {
                let scan =
                    scan_member_edges_checked(&workspace.members[m_idx].path).map_err(|error| {
                        LpmError::Io(std::io::Error::new(
                            error.kind(),
                            format!(
                                "failed to scan source edges in {}: {error}",
                                workspace.members[m_idx].path.display()
                            ),
                        ))
                    })?;
                Ok((m_idx, scan))
            })
            .collect::<Result<HashMap<_, _>, LpmError>>()?
    } else {
        let mut map = HashMap::with_capacity(governed_members.len());
        for &m_idx in &governed_members {
            let scan =
                scan_member_edges_checked(&workspace.members[m_idx].path).map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to scan source edges in {}: {error}",
                            workspace.members[m_idx].path.display()
                        ),
                    ))
                })?;
            map.insert(m_idx, scan);
        }
        map
    };

    let mut violations_set: BTreeSet<BoundaryViolation> = BTreeSet::new();

    for &src_idx in &governed_members {
        let src_member = &workspace.members[src_idx];
        let src_rel_dir = &member_rel_dirs[src_idx];
        let src_name = &member_names[src_idx];
        let manifest_file = join_workspace_rel(src_rel_dir, "package.json");

        // 1. Manifest edges (dependencies / devDependencies / optionalDependencies / peerDependencies).
        let all_manifest_deps = src_member
            .package
            .dependencies
            .iter()
            .chain(src_member.package.dev_dependencies.iter())
            .chain(src_member.package.optional_dependencies.iter())
            .chain(src_member.package.peer_dependencies.iter());
        for (dep_name, dep_spec) in all_manifest_deps {
            let local_target_rel = dep_spec
                .strip_prefix("link:")
                .or_else(|| dep_spec.strip_prefix("file:"))
                .and_then(|rel| {
                    let target_dir = src_member.path.join(rel);
                    let canon = target_dir.canonicalize().ok()?;
                    canon
                        .starts_with(canonical_root)
                        .then(|| relative_posix_path(canonical_root, &canon))
                });
            let dst_idx = local_target_rel
                .as_deref()
                .and_then(|rel| member_by_dir.get(rel).copied())
                .or_else(|| member_by_name.get(dep_name.as_str()).copied());

            for &r_idx in &rules_by_member[src_idx] {
                let rule = &compiled[r_idx];
                let denied_target: Option<String> = if let Some(d_idx) = dst_idx {
                    if d_idx != src_idx
                        && rule.matches_member(
                            &rule.deny_matcher,
                            &member_rel_dirs[d_idx],
                            &member_names[d_idx],
                        )
                    {
                        Some(format!(
                            "{} ({})",
                            member_names[d_idx], member_rel_dirs[d_idx]
                        ))
                    } else {
                        None
                    }
                } else if let Some(ref rel) = local_target_rel {
                    if rel != src_rel_dir && rule.matches_workspace_path(rel) {
                        Some(rel.clone())
                    } else {
                        None
                    }
                } else if rule.deny_matcher.is_match(dep_name.as_str()) {
                    Some(dep_name.clone())
                } else {
                    None
                };

                if let Some(target) = denied_target {
                    violations_set.insert(BoundaryViolation {
                        severity: GovernanceSeverity::Error,
                        policy_source: rule.policy_source,
                        rule_from: rule.from_raw.to_owned(),
                        matched_deny: rule.deny_raw.to_owned(),
                        from_member: src_name.clone(),
                        from_path: src_rel_dir.clone(),
                        source_file: manifest_file.clone(),
                        line: None,
                        edge_class: "manifest",
                        specifier: format!("{dep_name}@{dep_spec}"),
                        target: target.clone(),
                        message: format!(
                            "`{src_name}` ({src_rel_dir}) declares `{dep_name}` ({dep_spec}) -> `{target}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                            rule.from_raw, rule.deny_raw
                        ),
                    });
                }
            }
        }

        // 2. AST 4-edge collector (bare, relative ../../, #imports, tsconfig paths, re-exports).
        let Some(scan) = scans.get(&src_idx) else {
            continue;
        };
        for file in &scan.files {
            let ws_source_file = join_workspace_rel(src_rel_dir, &file.relative_path);
            for edge in &file.edges {
                let targets = resolve_edge_targets(src_rel_dir, edge, scan);
                for target in targets {
                    match target {
                        WorkspaceEdgeTarget::Package {
                            package_name, via, ..
                        } => {
                            let edge_class = classify_boundary_edge_label(edge.kind, via, false);
                            let dst_idx = member_by_name.get(package_name.as_str()).copied();
                            for &r_idx in &rules_by_member[src_idx] {
                                let rule = &compiled[r_idx];
                                let denied = match dst_idx {
                                    Some(d_idx) if d_idx != src_idx => rule
                                        .matches_member(
                                            &rule.deny_matcher,
                                            &member_rel_dirs[d_idx],
                                            &member_names[d_idx],
                                        )
                                        .then(|| {
                                            format!(
                                                "{} ({})",
                                                member_names[d_idx], member_rel_dirs[d_idx]
                                            )
                                        }),
                                    Some(_) => None,
                                    None => rule
                                        .deny_matcher
                                        .is_match(package_name.as_str())
                                        .then(|| package_name.clone()),
                                };
                                if let Some(target_label) = denied {
                                    violations_set.insert(BoundaryViolation {
                                        severity: GovernanceSeverity::Error,
                                        policy_source: rule.policy_source,
                                        rule_from: rule.from_raw.to_owned(),
                                        matched_deny: rule.deny_raw.to_owned(),
                                        from_member: src_name.clone(),
                                        from_path: src_rel_dir.clone(),
                                        source_file: ws_source_file.clone(),
                                        line: Some(edge.line),
                                        edge_class,
                                        specifier: edge.specifier.clone(),
                                        target: target_label.clone(),
                                        message: format!(
                                            "`{ws_source_file}:{}` ({edge_class}) imports `{}` -> `{target_label}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                                            edge.line, edge.specifier, rule.from_raw, rule.deny_raw
                                        ),
                                    });
                                }
                            }
                        }
                        WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path,
                            via,
                        } => {
                            if is_path_within_member(src_rel_dir, &workspace_rel_path) {
                                continue;
                            }
                            let edge_class = classify_boundary_edge_label(edge.kind, via, true);
                            let dst_idx =
                                find_owning_member_index(member_rel_dirs, &workspace_rel_path);
                            for &r_idx in &rules_by_member[src_idx] {
                                let rule = &compiled[r_idx];
                                let denied = match dst_idx {
                                    Some(d_idx) if d_idx != src_idx => {
                                        if rule.matches_member(
                                            &rule.deny_matcher,
                                            &member_rel_dirs[d_idx],
                                            &member_names[d_idx],
                                        ) || rule.matches_workspace_path(&workspace_rel_path)
                                        {
                                            Some(format!(
                                                "{} ({workspace_rel_path})",
                                                member_names[d_idx]
                                            ))
                                        } else {
                                            None
                                        }
                                    }
                                    Some(_) => None,
                                    None => rule
                                        .matches_workspace_path(&workspace_rel_path)
                                        .then(|| workspace_rel_path.clone()),
                                };
                                if let Some(target_label) = denied {
                                    violations_set.insert(BoundaryViolation {
                                        severity: GovernanceSeverity::Error,
                                        policy_source: rule.policy_source,
                                        rule_from: rule.from_raw.to_owned(),
                                        matched_deny: rule.deny_raw.to_owned(),
                                        from_member: src_name.clone(),
                                        from_path: src_rel_dir.clone(),
                                        source_file: ws_source_file.clone(),
                                        line: Some(edge.line),
                                        edge_class,
                                        specifier: edge.specifier.clone(),
                                        target: target_label.clone(),
                                        message: format!(
                                            "`{ws_source_file}:{}` ({edge_class}) imports `{}` -> `{target_label}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                                            edge.line, edge.specifier, rule.from_raw, rule.deny_raw
                                        ),
                                    });
                                }
                            }
                        }
                        WorkspaceEdgeTarget::EscapesWorkspace { .. } => {}
                    }
                }
            }
        }
    }

    Ok(violations_set.into_iter().collect())
}

fn classify_boundary_edge_label(
    kind: ModuleEdgeKind,
    via: EdgeResolutionVia,
    is_workspace_path: bool,
) -> &'static str {
    match via {
        EdgeResolutionVia::SubpathImports => "subpath_import",
        EdgeResolutionVia::TsconfigPath | EdgeResolutionVia::TsconfigBaseUrl => "tsconfig_alias",
        EdgeResolutionVia::Direct => {
            if kind.is_reexport() {
                "re_export"
            } else if is_workspace_path {
                "relative_import"
            } else {
                "bare_import"
            }
        }
    }
}

fn is_path_within_member(member_rel_dir: &str, ws_rel_path: &str) -> bool {
    if member_rel_dir == "." {
        return false;
    }
    ws_rel_path == member_rel_dir
        || ws_rel_path
            .strip_prefix(member_rel_dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

// ─── Pillar D: Anti-Tampering `diff(P_base, P_head)` & Git Reader ──

fn diff_governance_policies(
    base: &EffectiveGovernancePolicy,
    head: &EffectiveGovernancePolicy,
    member_rel_dirs: &[String],
    member_names: &[String],
) -> Result<Vec<PolicyTamperingFinding>, LpmError> {
    let mut findings: BTreeSet<PolicyTamperingFinding> = BTreeSet::new();

    // 1. Removed singletons.
    for singleton in &base.singletons {
        if !head.singletons.contains(singleton) {
            findings.insert(PolicyTamperingFinding {
                code: "singleton_removed",
                rule: "workspace.rules.singletons",
                detail: format!(
                    "singleton `{singleton}` present in base policy was removed from head lpm.toml"
                ),
                base_value: singleton.clone(),
                head_value: "<removed>".to_string(),
            });
        }
    }

    // 2. Relaxed `no-circular-workspace-deps` severity.
    if head.no_circular_workspace_deps < base.no_circular_workspace_deps {
        findings.insert(PolicyTamperingFinding {
            code: "rule_severity_relaxed",
            rule: "workspace.rules.no-circular-workspace-deps",
            detail: format!(
                "`no-circular-workspace-deps` was relaxed from \"{}\" to \"{}\"",
                base.no_circular_workspace_deps.as_str(),
                head.no_circular_workspace_deps.as_str()
            ),
            base_value: base.no_circular_workspace_deps.as_str().to_owned(),
            head_value: head.no_circular_workspace_deps.as_str().to_owned(),
        });
    }

    // 3. Removed or altered `[[workspace.boundaries]]` rules (syntactic + semantic).
    let base_pairs = base.normalized_boundary_pairs();
    let head_pairs = head.normalized_boundary_pairs();
    for (from, deny) in &base_pairs {
        if !head_pairs.contains(&(from.clone(), deny.clone())) {
            findings.insert(PolicyTamperingFinding {
                code: "boundary_rule_removed",
                rule: "workspace.boundaries",
                detail: format!(
                    "boundary rule `from = \"{from}\"` / `deny = [\"{deny}\"]` from base policy was removed or altered in head lpm.toml"
                ),
                base_value: format!("from={from}, deny={deny}"),
                head_value: "<removed_or_altered>".to_string(),
            });
        }
    }

    // Semantic coverage check: verify every concrete `(m_from, m_deny)` workspace
    // member pair denied by `P_base` is still denied by `P_head`.
    if !base_pairs.is_empty() {
        let base_compiled: Vec<(GlobMatcher, GlobMatcher)> = base_pairs
            .iter()
            .map(|(f, d)| Ok((compile_glob_matcher(f)?, compile_glob_matcher(d)?)))
            .collect::<Result<Vec<_>, LpmError>>()?;
        let head_compiled: Vec<(GlobMatcher, GlobMatcher)> = head_pairs
            .iter()
            .map(|(f, d)| Ok((compile_glob_matcher(f)?, compile_glob_matcher(d)?)))
            .collect::<Result<Vec<_>, LpmError>>()?;

        let is_denied = |rules: &[(GlobMatcher, GlobMatcher)], s: usize, d: usize| -> bool {
            rules.iter().any(|(fm, dm)| {
                (fm.is_match(&member_rel_dirs[s]) || fm.is_match(&member_names[s]))
                    && (dm.is_match(&member_rel_dirs[d]) || dm.is_match(&member_names[d]))
            })
        };

        for s in 0..member_rel_dirs.len() {
            for d in 0..member_rel_dirs.len() {
                if s == d {
                    continue;
                }
                if is_denied(&base_compiled, s, d) && !is_denied(&head_compiled, s, d) {
                    findings.insert(PolicyTamperingFinding {
                        code: "boundary_coverage_reduced",
                        rule: "workspace.boundaries",
                        detail: format!(
                            "edge `{}` ({}) -> `{}` ({}) was denied under base policy but is permitted under head policy",
                            member_names[s], member_rel_dirs[s], member_names[d], member_rel_dirs[d]
                        ),
                        base_value: format!("deny {} -> {}", member_rel_dirs[s], member_rel_dirs[d]),
                        head_value: "allowed".to_string(),
                    });
                }
            }
        }
    }

    Ok(findings.into_iter().collect())
}

fn validate_git_ref_for_against(ref_spec: &str) -> Result<(), LpmError> {
    if ref_spec.is_empty() || ref_spec.len() > 256 {
        return Err(LpmError::Workspace(format!(
            "invalid `--against` git reference '{ref_spec}': must be 1..=256 bytes"
        )));
    }
    if ref_spec.starts_with('-') {
        return Err(LpmError::Workspace(format!(
            "invalid `--against` git reference '{ref_spec}': references cannot start with '-'"
        )));
    }
    if ref_spec
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
    {
        return Err(LpmError::Workspace(format!(
            "invalid `--against` git reference '{ref_spec}': contains forbidden characters"
        )));
    }
    Ok(())
}

fn load_baseline_project_config(
    canonical_workspace_root: &Path,
    base_ref: &str,
) -> Result<(AgainstSummary, Option<ProjectConfig>), LpmError> {
    validate_git_ref_for_against(base_ref)?;

    let run_git = |cwd: &Path, args: &[&str]| -> Result<std::process::Output, LpmError> {
        Command::new("git")
            .arg("--no-optional-locks")
            .arg("-C")
            .arg(cwd)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| {
                LpmError::Workspace(format!(
                    "failed to invoke `git` for `--against {base_ref}`: {error}"
                ))
            })
    };

    let toplevel_out = run_git(canonical_workspace_root, &["rev-parse", "--show-toplevel"])?;
    if !toplevel_out.status.success() {
        return Err(LpmError::Workspace(format!(
            "`--against {base_ref}` requires a git repository containing {}",
            canonical_workspace_root.display()
        )));
    }
    let toplevel = PathBuf::from(String::from_utf8_lossy(&toplevel_out.stdout).trim());
    let canonical_top = toplevel.canonicalize().unwrap_or(toplevel);

    let commit_spec = format!("{base_ref}^{{commit}}");
    let commit_out = run_git(&canonical_top, &["rev-parse", "--verify", &commit_spec])?;
    if !commit_out.status.success() {
        let stderr = String::from_utf8_lossy(&commit_out.stderr);
        return Err(LpmError::Workspace(format!(
            "cannot resolve `--against {base_ref}` to a git commit: {}",
            stderr.trim()
        )));
    }
    let base_commit = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_string();
    if base_commit.is_empty() || !base_commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LpmError::Workspace(format!(
            "cannot resolve `--against {base_ref}` to a valid git commit OID"
        )));
    }

    let lpm_toml_path = canonical_workspace_root.join("lpm.toml");
    let rel_toml = lpm_toml_path.strip_prefix(&canonical_top).map_err(|_| {
        LpmError::Workspace(format!(
            "workspace root {} is outside git repository {}",
            canonical_workspace_root.display(),
            canonical_top.display()
        ))
    })?;
    let rel_unix = rel_toml.to_string_lossy().replace('\\', "/");

    // Inspect tree entry at immutable `base_commit` so symlinks/submodules are
    // rejected and missing `lpm.toml` is cleanly distinguished from git errors.
    let ls_out = run_git(
        &canonical_top,
        &["ls-tree", "-z", &base_commit, "--", &rel_unix],
    )?;
    if !ls_out.status.success() {
        let stderr = String::from_utf8_lossy(&ls_out.stderr);
        return Err(LpmError::Workspace(format!(
            "failed to inspect `{base_ref}:{rel_unix}` via git: {}",
            stderr.trim()
        )));
    }
    if ls_out.stdout.is_empty() {
        return Ok((
            AgainstSummary {
                base_ref: base_ref.to_owned(),
                base_commit,
                base_lpm_toml_present: false,
            },
            None,
        ));
    }

    // Format of `ls-tree -z`: `<mode> <type> <oid>\t<path>\0`
    let first_record = ls_out.stdout.split(|&b| b == 0).next().unwrap_or(&[]);
    let header = first_record.split(|&b| b == b'\t').next().unwrap_or(&[]);
    let header_str = std::str::from_utf8(header).map_err(|_| {
        LpmError::Workspace(format!(
            "unexpected non-UTF-8 git ls-tree header for `{base_ref}:{rel_unix}`"
        ))
    })?;
    let parts: Vec<&str> = header_str.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(LpmError::Workspace(format!(
            "unexpected git ls-tree output for `{base_ref}:{rel_unix}`"
        )));
    }
    let (mode, obj_type, oid) = (parts[0], parts[1], parts[2]);
    if obj_type != "blob" || !matches!(mode, "100644" | "100755") {
        return Err(LpmError::Workspace(format!(
            "baseline `{base_ref}:{rel_unix}` is not a regular file blob (mode {mode}, type {obj_type})"
        )));
    }
    if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LpmError::Workspace(format!(
            "unexpected git blob OID for `{base_ref}:{rel_unix}`"
        )));
    }

    let type_out = run_git(&canonical_top, &["cat-file", "-t", oid])?;
    if !type_out.status.success() || String::from_utf8_lossy(&type_out.stdout).trim() != "blob" {
        return Err(LpmError::Workspace(format!(
            "baseline `{base_ref}:{rel_unix}` object `{oid}` is not a git blob"
        )));
    }

    let size_out = run_git(&canonical_top, &["cat-file", "-s", oid])?;
    if !size_out.status.success() {
        return Err(LpmError::Workspace(format!(
            "failed to read size of baseline `{base_ref}:{rel_unix}`"
        )));
    }
    let size_bytes: u64 = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .map_err(|_| {
            LpmError::Workspace(format!(
                "invalid blob size for baseline `{base_ref}:{rel_unix}`"
            ))
        })?;
    if size_bytes > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Workspace(format!(
            "baseline `{base_ref}:{rel_unix}` exceeds the {}-byte config size cap",
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
        )));
    }

    let blob_out = run_git(&canonical_top, &["cat-file", "blob", oid])?;
    if !blob_out.status.success() {
        return Err(LpmError::Workspace(format!(
            "failed to read baseline blob `{base_ref}:{rel_unix}`"
        )));
    }
    if blob_out.stdout.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Workspace(format!(
            "baseline `{base_ref}:{rel_unix}` exceeds the {}-byte config size cap",
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
        )));
    }
    let content = String::from_utf8(blob_out.stdout).map_err(|_| {
        LpmError::Workspace(format!(
            "baseline `{base_ref}:{rel_unix}` is not valid UTF-8"
        ))
    })?;
    let label = PathBuf::from(format!("{base_ref}:{rel_unix}"));
    let config = parse_project_config_str(&content, &label)?;

    Ok((
        AgainstSummary {
            base_ref: base_ref.to_owned(),
            base_commit,
            base_lpm_toml_present: true,
        },
        Some(config),
    ))
}

// ─── Shared Path & Graph Helpers ───────────────────────────────────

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

fn add_local_path_manifest_forward_edges(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    member_rel_dirs: &[String],
    adj: &mut [BTreeSet<usize>],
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
            if let Some(&dst_idx) = dir_to_idx.get(rel_posix.as_str()) {
                adj[src_idx].insert(dst_idx);
            }
        }
    }
}

fn print_human_check(report: &WorkspaceCheckReport) {
    if report.success {
        println!(
            "{} passed (singletons: {}, circular: {}, boundaries: {})",
            install_ui::section("Workspace check"),
            report.rules_evaluated.singletons,
            report.rules_evaluated.no_circular_workspace_deps,
            report.rules_evaluated.boundaries
        );
    } else {
        println!("{} failed", install_ui::section("Workspace check"));
    }

    for finding in &report.policy_tampering {
        install_ui::warn_untrusted(&format!(
            "[policy_tampering] {}: {}",
            finding.code, finding.detail
        ));
    }
    for v in &report.singleton_violations {
        println!(
            "  {} {} — {}",
            install_ui::bold("[singleton]"),
            sanitize_terminal_inline(&v.package),
            sanitize_terminal_inline(&v.message)
        );
        println!(
            "    {} {}",
            install_ui::dim("fix:"),
            sanitize_terminal_inline(&v.remediation)
        );
    }
    for v in &report.circular_violations {
        println!(
            "  {} {}",
            install_ui::bold("[circular]"),
            sanitize_terminal_inline(&v.message)
        );
    }
    for v in &report.boundary_violations {
        let loc = match v.line {
            Some(line) => format!("{}:{line}", v.source_file),
            None => v.source_file.clone(),
        };
        println!(
            "  {} {} — {}",
            install_ui::bold("[boundary]"),
            sanitize_terminal_inline(&loc),
            sanitize_terminal_inline(&v.message)
        );
    }
    if let Some(rem) = &report.remediation {
        println!(
            "  {} {} ({})",
            install_ui::dim("remediation:"),
            sanitize_terminal_inline(&rem.summary),
            install_ui::cyan(&sanitize_terminal_inline(&rem.command))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .output()
            .expect("invoke git");
        assert!(
            out.status.success(),
            "git {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn boundaries_catch_manifest_bare_relative_subpath_and_reexport_violations() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"gov-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[workspace.rules]
no-circular-workspace-deps = "error"

[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*", "packages/ui"]
"#,
        )
        .unwrap();

        let core = root.join("packages/core");
        std::fs::create_dir_all(core.join("src")).unwrap();
        std::fs::write(
            core.join("package.json"),
            r##"{
                "name": "@acme/core",
                "version": "1.0.0",
                "dependencies": { "@acme/ui": "workspace:*" },
                "imports": {
                    "#app-secret": "../../apps/web/src/secret.ts"
                }
            }"##,
        )
        .unwrap();
        std::fs::write(
            core.join("src/index.ts"),
            r##"
import { Button } from "@acme/ui";
import { leak } from "../../../apps/web/src/leak";
import { secret } from "#app-secret";
export { forwarded } from "@acme/web";
"##,
        )
        .unwrap();

        let ui = root.join("packages/ui");
        std::fs::create_dir_all(ui.join("src")).unwrap();
        std::fs::write(
            ui.join("package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(ui.join("src/index.ts"), "export const Button = 1;\n").unwrap();

        let web = root.join("apps/web");
        std::fs::create_dir_all(web.join("src")).unwrap();
        std::fs::write(
            web.join("package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(web.join("src/leak.ts"), "export const leak = 1;\n").unwrap();
        std::fs::write(web.join("src/secret.ts"), "export const secret = 2;\n").unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        assert_eq!(report.error_code, Some("workspace_governance_failed"));
        assert_eq!(report.circular_violations.len(), 1);

        let edge_classes: BTreeSet<&str> = report
            .boundary_violations
            .iter()
            .map(|v| v.edge_class)
            .collect();
        assert!(edge_classes.contains("manifest"), "{edge_classes:?}");
        assert!(edge_classes.contains("bare_import"), "{edge_classes:?}");
        assert!(edge_classes.contains("relative_import"), "{edge_classes:?}");
        assert!(edge_classes.contains("subpath_import"), "{edge_classes:?}");
        assert!(edge_classes.contains("re_export"), "{edge_classes:?}");
    }

    #[test]
    fn against_base_catches_policy_tampering_even_when_head_rules_pass() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"tamper-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[workspace.rules]
singletons = ["react"]
no-circular-workspace-deps = "error"

[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const ok = true;\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "export const app = true;\n",
        )
        .unwrap();
        // Write minimal valid lockfile so singleton check has a lockfile to inspect.
        lpm_lockfile::Lockfile::default()
            .write_all(&root.join("lpm.lock"))
            .unwrap();

        git(root, &["add", "."]);
        git(root, &["commit", "-m", "baseline"]);

        // Agent weakens lpm.toml by removing singleton, relaxing circular rule,
        // and removing boundary rule while leaving source clean under head rules.
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[workspace.rules]
singletons = []
no-circular-workspace-deps = "warn"
"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some("HEAD")).unwrap();
        assert!(!report.success);
        assert_eq!(report.error_code, Some("policy_tampering"));

        let codes: BTreeSet<&str> = report.policy_tampering.iter().map(|f| f.code).collect();
        assert!(codes.contains("singleton_removed"), "{codes:?}");
        assert!(codes.contains("rule_severity_relaxed"), "{codes:?}");
        assert!(codes.contains("boundary_rule_removed"), "{codes:?}");
        assert!(codes.contains("boundary_coverage_reduced"), "{codes:?}");
        assert_eq!(report.remediation.as_ref().map(|r| r.actor), Some("human"));
    }

    #[test]
    fn singletons_detect_version_peer_context_and_source_identity_splits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"singleton-ws","private":true,"workspaces":["apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[workspace.rules]
singletons = ["react", "@emotion/react"]
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/a")).unwrap();
        std::fs::write(
            root.join("apps/a/package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/b")).unwrap();
        std::fs::write(
            root.join("apps/b/package.json"),
            r#"{"name":"@acme/b","version":"1.0.0"}"#,
        )
        .unwrap();

        // Build a v17 union lockfile containing:
        // - `react`: two versions (18.3.1 vs 19.0.0) -> version split
        // - `@emotion/react`: same version (11.14.0), two distinct peer-context instance IDs -> peer_context split
        let sri_a = format!(
            "sha512-{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 64])
        );
        let sri_b = format!(
            "sha512-{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 64])
        );
        let sri_c = format!(
            "sha512-{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [3u8; 64])
        );
        let src_url = Some("registry+https://registry.npmjs.org".to_string());
        let react_18_id = lpm_common::PackageInstanceId::derive(
            "react",
            "18.3.1",
            "registry+https://registry.npmjs.org",
            "apps/a/react@18.3.1",
        );
        let react_19_id = lpm_common::PackageInstanceId::derive(
            "react",
            "19.0.0",
            "registry+https://registry.npmjs.org",
            "apps/b/react@19.0.0",
        );
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let react_18 = lpm_lockfile::LockedPackage {
            name: "react".to_string(),
            version: "18.3.1".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_a),
            instance_id: Some(react_18_id),
            ..Default::default()
        };
        let react_19 = lpm_lockfile::LockedPackage {
            name: "react".to_string(),
            version: "19.0.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_b),
            instance_id: Some(react_19_id),
            ..Default::default()
        };
        let emo_1_id = lpm_common::PackageInstanceId::derive(
            "@emotion/react",
            "11.14.0",
            "registry+https://registry.npmjs.org",
            "apps/a/react@18.3.1",
        );
        let emo_2_id = lpm_common::PackageInstanceId::derive(
            "@emotion/react",
            "11.14.0",
            "registry+https://registry.npmjs.org",
            "apps/b/react@19.0.0",
        );
        let mut emo_1 = lpm_lockfile::LockedPackage {
            name: "@emotion/react".to_string(),
            version: "11.14.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_c.clone()),
            instance_id: Some(emo_1_id),
            ..Default::default()
        };
        emo_1
            .peer_edges
            .push(lpm_common::PeerEdge::registry("react", "react", "18.3.1"));
        emo_1.peer_targets.insert("react".to_string(), react_18_id);
        let mut emo_2 = lpm_lockfile::LockedPackage {
            name: "@emotion/react".to_string(),
            version: "11.14.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_c),
            instance_id: Some(emo_2_id),
            ..Default::default()
        };
        emo_2
            .peer_edges
            .push(lpm_common::PeerEdge::registry("react", "react", "19.0.0"));
        emo_2.peer_targets.insert("react".to_string(), react_19_id);

        let mut imp_a = lpm_lockfile::Lockfile::new();
        imp_a.add_package(react_18);
        imp_a.add_package(emo_1);
        imp_a.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_18_id),
                package: "react".to_string(),
                version: "18.3.1".to_string(),
                source: src_url.clone(),
            },
        );
        imp_a.root_resolutions.insert(
            "@emotion/react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(emo_1_id),
                package: "@emotion/react".to_string(),
                version: "11.14.0".to_string(),
                source: src_url.clone(),
            },
        );
        imp_a
            .importers
            .entry(".".to_string())
            .or_default()
            .dependencies
            .extend([
                ("react".to_string(), "^18.0.0".to_string()),
                ("@emotion/react".to_string(), "^11.14.0".to_string()),
            ]);

        let mut imp_b = lpm_lockfile::Lockfile::new();
        imp_b.add_package(react_19);
        imp_b.add_package(emo_2);
        imp_b.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_19_id),
                package: "react".to_string(),
                version: "19.0.0".to_string(),
                source: src_url.clone(),
            },
        );
        imp_b.root_resolutions.insert(
            "@emotion/react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(emo_2_id),
                package: "@emotion/react".to_string(),
                version: "11.14.0".to_string(),
                source: src_url,
            },
        );
        imp_b
            .importers
            .entry(".".to_string())
            .or_default()
            .dependencies
            .extend([
                ("react".to_string(), "^19.0.0".to_string()),
                ("@emotion/react".to_string(), "^11.14.0".to_string()),
            ]);

        lockfile.replace_importer("apps/a", imp_a).unwrap();
        lockfile.replace_importer("apps/b", imp_b).unwrap();
        lockfile.write_all(&root.join("lpm.lock")).unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        assert_eq!(report.singleton_violations.len(), 2);

        let react_v = report
            .singleton_violations
            .iter()
            .find(|v| v.package == "react")
            .unwrap();
        assert!(react_v.split_kinds.contains(&"version"));
        assert!(react_v.remediation.contains("19.0.0"));

        let emo_v = report
            .singleton_violations
            .iter()
            .find(|v| v.package == "@emotion/react")
            .unwrap();
        assert!(emo_v.split_kinds.contains(&"peer_context"));
        assert_eq!(emo_v.instances.len(), 2);
    }
}
