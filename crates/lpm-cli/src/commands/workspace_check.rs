//! `lpm workspace check [--against <base-sha>] [--json]` — built-in,
//! tamper-resistant workspace governance verification.
//!
//! Always operates on the complete workspace (ignores worktree focus).
//! Enforces:
//! - `[workspace.rules] singletons` (verify-only across `lpm.lock` + workspace members:
//!   version, canonical peer-edge context, and normalized source identity)
//! - `[workspace.rules] no-circular-workspace-deps` (`"error" | "warn" | "off"`)
//! - `[[workspace.boundaries]]` across manifest edges and all 4 AST edge classes
//!   (bare imports, relative `../../` escapes, `#imports`, `tsconfig.json` `paths`/`baseUrl`,
//!   re-exports, and symlink escapes)
//! - `--against <base-sha>`: hardened TOCTOU-free git reader evaluating BOTH
//!   `check(H, P_base)` AND `diff(P_base, P_head)` (including workspace membership
//!   and rename coverage) so policy weakening is caught even when `check(H, P_head)` passes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use globset::{GlobBuilder, GlobMatcher};
use lpm_ast::edges::{
    EdgeResolutionVia, EdgeScanOptions, MemberEdgeScan, ModuleEdgeKind,
    NestedSubpathImportsOverlay, SpecifierClass, SubpathImportsMap, WorkspaceEdgeTarget,
    is_governance_skipped_member_subpath, is_unc_or_device_path,
    parse_subpath_imports_from_json_value, resolve_absolute_path_in_workspace,
    resolve_edge_targets_with_nested_overlay, resolve_member_relative_to_workspace,
    resolve_relative_with_bounce_back, run_in_scan_pool, safe_canonicalize_confined,
    scan_member_edges_with_options, scan_single_file_edges_in_dir_with_max_bytes,
};
use lpm_cli_config::project_config::{
    ProjectConfig, WorkspaceBoundaryProjectRule, WorkspaceRuleSeverity, load_project_config_dir,
    normalize_boundary_glob, parse_project_config_str,
};
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_task::graph::WorkspaceGraph;
use rayon::prelude::*;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::commands::workspace_impact::{expand_catalog_spec, resolve_manifest_dep_to_member};
use crate::install_ui;

const MAX_COVERAGE_REDUCED_FINDINGS: usize = 50;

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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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
            let from = normalize_boundary_glob(&rule.from);
            for deny in &rule.deny {
                pairs.insert((from.clone(), normalize_boundary_glob(deny)));
            }
        }
        pairs
    }
}

#[derive(Debug, Clone)]
struct BaseMemberRecord {
    rel_dir: String,
    name: String,
}

struct BaselineSnapshot {
    summary: AgainstSummary,
    config: Option<ProjectConfig>,
    lpm_toml_git_rel: String,
    git_toplevel: PathBuf,
    ws_git_prefix: String,
    base_members: Vec<BaseMemberRecord>,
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

/// Preloaded governance baseline returned by
/// `prepare_workspace_governance_for_verify` so `lpm verify` never invokes
/// baseline git inspection twice and fails closed on baseline load errors.
pub struct PreparedWorkspaceGovernance {
    baseline: Option<BaselineSnapshot>,
}

/// Prepare governance evaluation for `lpm verify`.
///
/// Returns `Ok(None)` ONLY when neither head nor baseline configures governance
/// rules. Propagates baseline load errors (fail-closed) so an unreadable or
/// tampered baseline never silently disables the governance step.
pub fn prepare_workspace_governance_for_verify(
    workspace: &lpm_workspace::Workspace,
    head_config: Option<&ProjectConfig>,
    against: Option<&str>,
) -> Result<Option<PreparedWorkspaceGovernance>, LpmError> {
    let head_has = head_config.is_some_and(ProjectConfig::has_workspace_governance);
    let Some(base_ref) = against else {
        return Ok(head_has.then_some(PreparedWorkspaceGovernance { baseline: None }));
    };
    let canonical_root = workspace.root.canonicalize().map_err(LpmError::Io)?;
    let snapshot = load_baseline_snapshot(&canonical_root, base_ref)?;
    let base_has = snapshot
        .config
        .as_ref()
        .is_some_and(ProjectConfig::has_workspace_governance);
    if head_has || base_has {
        Ok(Some(PreparedWorkspaceGovernance {
            baseline: Some(snapshot),
        }))
    } else {
        Ok(None)
    }
}

pub fn evaluate_workspace_check(
    workspace: &lpm_workspace::Workspace,
    against: Option<&str>,
) -> Result<WorkspaceCheckReport, LpmError> {
    let head_config = load_project_config_dir(&workspace.root)?;
    evaluate_workspace_check_with_config(workspace, head_config.as_ref(), against)
}

pub fn evaluate_workspace_check_with_config(
    workspace: &lpm_workspace::Workspace,
    head_config: Option<&ProjectConfig>,
    against: Option<&str>,
) -> Result<WorkspaceCheckReport, LpmError> {
    let canonical_root = workspace.root.canonicalize().map_err(LpmError::Io)?;
    let baseline = match against {
        Some(base_ref) => Some(load_baseline_snapshot(&canonical_root, base_ref)?),
        None => None,
    };
    evaluate_workspace_check_inner(workspace, &canonical_root, head_config, baseline)
}

pub fn evaluate_prepared_workspace_check(
    workspace: &lpm_workspace::Workspace,
    head_config: Option<&ProjectConfig>,
    prepared: PreparedWorkspaceGovernance,
) -> Result<WorkspaceCheckReport, LpmError> {
    let canonical_root = workspace.root.canonicalize().map_err(LpmError::Io)?;
    evaluate_workspace_check_inner(workspace, &canonical_root, head_config, prepared.baseline)
}

fn evaluate_workspace_check_inner(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    head_config: Option<&ProjectConfig>,
    baseline: Option<BaselineSnapshot>,
) -> Result<WorkspaceCheckReport, LpmError> {
    let graph = WorkspaceGraph::from_workspace(workspace);

    // Governance checks are workspace-wide and ignore focus: a stale or broken
    // focus filter must never block `lpm workspace check`.
    let focus_envelope = match crate::workspace_focus::resolve_workspace_focus(workspace, &graph) {
        Ok(focus) => focus.to_envelope(),
        Err(_) => crate::workspace_focus::WorkspaceFocusEnvelope {
            active: false,
            source: crate::workspace_focus::FocusSource::None,
            filters: Vec::new(),
            member_count: workspace.members.len(),
            workspace_member_count: workspace.members.len(),
            unchecked_dependents: Vec::new(),
        },
    };

    let head_policy = EffectiveGovernancePolicy::from_config(head_config);
    let base_policy = baseline
        .as_ref()
        .map(|snap| EffectiveGovernancePolicy::from_config(snap.config.as_ref()));

    let member_rel_dirs: Vec<String> = workspace
        .members
        .iter()
        .map(|m| relative_posix_path(canonical_root, &m.path))
        .collect();
    // Use `rel_dir` consistently for nameless members on both head and baseline
    // so unchanged nameless members never look renamed against `unnamed-{idx}`.
    let member_names: Vec<String> = workspace
        .members
        .iter()
        .zip(member_rel_dirs.iter())
        .map(|(m, rel)| m.package.name.clone().unwrap_or_else(|| rel.clone()))
        .collect();

    // Detect base members that were moved AND renamed together (including when a
    // stub package or overwritten stub file remains at the original directory) via
    // unique non-config source blob OIDs and pure tree/index git rename detection.
    // Runs zero git subprocesses unless at least one new head member appeared.
    let path_ci = cfg!(any(target_os = "macos", target_os = "windows"));
    let relocated_renamed: HashMap<String, Vec<BaseMemberRecord>> = match baseline.as_ref() {
        Some(snap) if !snap.base_members.is_empty() => detect_moved_and_renamed_members(
            &snap.git_toplevel,
            &snap.summary.base_commit,
            &snap.ws_git_prefix,
            canonical_root,
            &snap.base_members,
            &member_rel_dirs,
            &member_names,
            path_ci,
        )?,
        _ => HashMap::new(),
    };

    let evicted_occupied_dirs: HashSet<String> = match baseline.as_ref() {
        Some(snap) if !snap.base_members.is_empty() => compute_evicted_occupied_base_dirs(
            canonical_root,
            &snap.git_toplevel,
            &snap.ws_git_prefix,
            &snap.base_members,
            &member_rel_dirs,
            &member_names,
            path_ci,
        )?,
        _ => HashSet::new(),
    };

    // Evaluate policy diff `diff(P_base, P_head)` (rules + governed membership).
    let mut policy_tampering = match (base_policy.as_ref(), baseline.as_ref()) {
        (Some(base), Some(snap)) => diff_governance_policies(
            base,
            &head_policy,
            &snap.base_members,
            &member_rel_dirs,
            &member_names,
            &relocated_renamed,
            &evicted_occupied_dirs,
        )?,
        _ => Vec::new(),
    };

    // Merge rules from P_base and P_head so we evaluate BOTH `check(H, P_base)`
    // and `check(H, P_head)` in a single pass while tracking `policy_source`.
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
    let catalogs = &workspace.root_package.catalogs;

    let singleton_violations = check_singletons(workspace, canonical_root, &singleton_sources)?;

    let circular_violations = if effective_circular_sev != WorkspaceRuleSeverity::Off {
        check_circular_workspace_deps(
            workspace,
            canonical_root,
            &member_rel_dirs,
            &member_names,
            catalogs,
            effective_circular_sev,
            circular_source,
        )
    } else {
        Vec::new()
    };

    // Track evicted base member directories, renamed base member names, AND
    // moved base member directories (same package name relocated via `git mv`,
    // or move+rename matched by source blob OID / `git diff -M`) so
    // `check(H, P_base)` catches violations even if an agent renames or moves
    // a member without touching `lpm.toml`.
    let (evicted_base_members, renamed_base_names, moved_base_dirs) = match baseline.as_ref() {
        Some(snap) => {
            let path_ci = cfg!(any(target_os = "macos", target_os = "windows"));
            let head_by_dir_norm: HashMap<String, (&str, &str)> = member_rel_dirs
                .iter()
                .zip(member_names.iter())
                .map(|(d, n)| (normalize_dir_key(d, path_ci), (d.as_str(), n.as_str())))
                .collect();
            let mut head_dirs_by_name: HashMap<&str, Vec<&str>> = HashMap::new();
            for (d, n) in member_rel_dirs.iter().zip(member_names.iter()) {
                head_dirs_by_name
                    .entry(n.as_str())
                    .or_default()
                    .push(d.as_str());
            }
            let mut evicted: Vec<BaseMemberRecord> = Vec::new();
            let mut renamed: HashMap<String, Vec<String>> = HashMap::new();
            let mut moved: HashMap<String, Vec<String>> = HashMap::new();
            for (new_dir, matched_base_list) in &relocated_renamed {
                for bm in matched_base_list {
                    moved
                        .entry(new_dir.clone())
                        .or_default()
                        .push(bm.rel_dir.clone());
                    renamed
                        .entry(new_dir.clone())
                        .or_default()
                        .push(bm.name.clone());
                }
            }
            for bm in &snap.base_members {
                let bm_norm = normalize_dir_key(&bm.rel_dir, path_ci);
                match head_by_dir_norm.get(&bm_norm).copied() {
                    None => {
                        let same_name_dirs = head_dirs_by_name.get(bm.name.as_str());
                        if let Some(new_dirs) = same_name_dirs {
                            for &new_dir in new_dirs {
                                moved
                                    .entry(new_dir.to_owned())
                                    .or_default()
                                    .push(bm.rel_dir.clone());
                            }
                        }
                        if evicted_occupied_dirs.contains(&bm.rel_dir) {
                            evicted.push(bm.clone());
                        }
                    }
                    Some((head_dir, head_name)) if head_name != bm.name => {
                        renamed
                            .entry(head_dir.to_owned())
                            .or_default()
                            .push(bm.name.clone());
                        if head_dir != bm.rel_dir {
                            moved
                                .entry(head_dir.to_owned())
                                .or_default()
                                .push(bm.rel_dir.clone());
                        }
                        // Also catch move-with-stub (`git mv packages/core libs/engine`
                        // while leaving a differently named stub package at `packages/core`).
                        if let Some(new_dirs) = head_dirs_by_name.get(bm.name.as_str()) {
                            for &new_dir in new_dirs {
                                if normalize_dir_key(new_dir, path_ci) != bm_norm {
                                    moved
                                        .entry(new_dir.to_owned())
                                        .or_default()
                                        .push(bm.rel_dir.clone());
                                }
                            }
                        }
                    }
                    Some((head_dir, _)) => {
                        if head_dir != bm.rel_dir {
                            moved
                                .entry(head_dir.to_owned())
                                .or_default()
                                .push(bm.rel_dir.clone());
                        }
                    }
                }
            }
            (evicted, renamed, moved)
        }
        None => (Vec::new(), HashMap::new(), HashMap::new()),
    };

    let mut warnings = Vec::new();
    let boundary_violations = if !merged_boundaries.is_empty() {
        check_boundaries(
            workspace,
            canonical_root,
            &member_rel_dirs,
            &member_names,
            &evicted_base_members,
            &renamed_base_names,
            &moved_base_dirs,
            catalogs,
            &merged_boundaries,
            &mut warnings,
        )?
    } else {
        Vec::new()
    };

    policy_tampering.sort();
    policy_tampering.dedup();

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
        let (base_label, base_commit, rel_toml) = match baseline.as_ref() {
            Some(snap) => (
                snap.summary.base_ref.as_str(),
                snap.summary.base_commit.as_str(),
                snap.lpm_toml_git_rel.as_str(),
            ),
            None => ("HEAD", "HEAD", "lpm.toml"),
        };
        let quoted_rel_toml = shell_quote_path(rel_toml);
        (
            Some("policy_tampering"),
            Some(format!(
                "workspace governance policy in lpm.toml was weakened relative to `{base_label}` ({} tampering finding(s))",
                policy_tampering.len()
            )),
            Some(GovernanceRemediation {
                actor: "human",
                summary: format!(
                    "Restore the baseline governance rules from `{base_label}` or obtain independent human review for policy changes."
                ),
                command: format!("git diff {base_commit} -- {quoted_rel_toml}"),
            }),
        )
    } else if has_errors {
        let singleton_errs = singleton_violations
            .iter()
            .filter(|v| v.severity == GovernanceSeverity::Error)
            .count();
        let circular_errs = circular_violations
            .iter()
            .filter(|v| v.severity == GovernanceSeverity::Error)
            .count();
        let boundary_errs = boundary_violations
            .iter()
            .filter(|v| v.severity == GovernanceSeverity::Error)
            .count();
        let scan_only_errs = singleton_errs == 0
            && circular_errs == 0
            && boundary_errs > 0
            && boundary_violations
                .iter()
                .filter(|v| v.severity == GovernanceSeverity::Error)
                .all(|v| v.edge_class == "bridge_scan_error");
        let total = singleton_errs + circular_errs + boundary_errs;
        if scan_only_errs {
            (
                Some("workspace_governance_scan_incomplete"),
                Some(format!(
                    "workspace governance scan could not fully verify {total} bridge or manifest file(s)"
                )),
                Some(GovernanceRemediation {
                    actor: "human",
                    summary: "Built or generated bridge files or nested manifests could not be verified within scan safety limits; inspect the reported bridge_scan_error entries.".to_string(),
                    command: "lpm workspace check --json".to_string(),
                }),
            )
        } else {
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
        }
    } else {
        (None, None, None)
    };

    Ok(WorkspaceCheckReport {
        success: !has_errors,
        error,
        error_code,
        workspace_wide: true,
        focus: focus_envelope,
        against: baseline.map(|snap| snap.summary),
        rules_evaluated: RulesEvaluatedSummary {
            singletons: singleton_sources.len(),
            no_circular_workspace_deps: effective_circular_sev.as_str(),
            boundaries: merged_boundaries.len(),
        },
        singleton_violations,
        circular_violations,
        boundary_violations,
        policy_tampering,
        warnings,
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

/// Collect warning-level diagnostics from a passing governance report so
/// `lpm verify` surfaces warning-only cycles or unmatched rules instead of
/// dropping them silently.
pub fn format_governance_warnings(report: &WorkspaceCheckReport) -> Option<String> {
    let mut items = Vec::new();
    for v in &report.circular_violations {
        if v.severity == GovernanceSeverity::Warning {
            items.push(v.message.clone());
        }
    }
    for w in &report.warnings {
        items.push(w.clone());
    }
    if items.is_empty() {
        return None;
    }
    let count = items.len();
    let preview: Vec<&str> = items.iter().take(3).map(String::as_str).collect();
    Some(format!("{count} warning(s): {}", preview.join("; ")))
}

// ─── Verify-Only Singletons ────────────────────────────────────────

fn check_singletons(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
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
                remediation:
                    "Run `lpm install` to generate lpm.lock before running workspace governance checks."
                        .to_string(),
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

    // Fail closed if any workspace member's declared dependency specifiers have
    // drifted from its recorded importer snapshot in `lpm.lock`.
    let stale_importers = detect_stale_lockfile_importers(workspace, canonical_root, &lockfile);
    if !stale_importers.is_empty() {
        let mut violations = Vec::new();
        let summary = stale_importers.join(", ");
        for (pkg, &policy_source) in singleton_sources {
            violations.push(SingletonViolation {
                package: pkg.clone(),
                severity: GovernanceSeverity::Error,
                policy_source,
                split_kinds: vec!["stale_lockfile"],
                instances: Vec::new(),
                message: format!(
                    "cannot verify singleton `{pkg}` because lpm.lock is out of sync with workspace manifest(s): {summary}"
                ),
                remediation: "Run `lpm install` to update lpm.lock before running `lpm workspace check`."
                    .to_string(),
            });
        }
        return Ok(violations);
    }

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

    // Index workspace member directories so injected `directory+...` / `link+...`
    // rows collapse cleanly with their workspace member source identity.
    let mut member_rel_set: HashSet<String> = HashSet::new();
    let mut local_members_by_name: HashMap<&str, Vec<(String, String)>> = HashMap::new();
    for member in &workspace.members {
        let rel = relative_posix_path(canonical_root, &member.path);
        member_rel_set.insert(rel.clone());
        if let Some(name) = member.package.name.as_deref() {
            let ver = member
                .package
                .version
                .clone()
                .unwrap_or_else(|| "0.0.0".to_string());
            local_members_by_name
                .entry(name)
                .or_default()
                .push((ver, rel));
        }
    }

    let mut violations = Vec::new();
    for (singleton_name, &policy_source) in singleton_sources {
        // Key strictly on `(version, normalized_source, canonical_peer_edges)`
        // rather than `instance_id` so BFS path differences never cause false
        // alarms and distinct `peer_edges` with matching `instance_id` are caught.
        type InstanceKey = (String, String, Vec<String>);
        let mut groups: BTreeMap<InstanceKey, BTreeSet<String>> = BTreeMap::new();
        let mut seen_workspace_rels: HashSet<String> = HashSet::new();

        let record_locked_package =
            |groups: &mut BTreeMap<InstanceKey, BTreeSet<String>>,
             seen_workspace_rels: &mut HashSet<String>,
             locked: &lpm_lockfile::LockedPackage,
             importers: &BTreeSet<String>| {
                let peer_edges = canonical_peer_edge_signature(locked);
                // If a local `directory+` / `link+` source is referenced by multiple
                // importers at different relative depths, normalize per importer.
                let raw_source = locked.source.as_deref();
                let is_local_rel = raw_source
                    .is_some_and(|s| s.starts_with("directory+") || s.starts_with("link+"));
                if is_local_rel && !importers.is_empty() {
                    for imp in importers {
                        let norm_src = normalize_locked_source(
                            raw_source,
                            imp,
                            canonical_root,
                            &member_rel_set,
                        );
                        if let Some(ws_rel) = norm_src.strip_prefix("workspace:") {
                            seen_workspace_rels.insert(ws_rel.to_owned());
                        }
                        groups
                            .entry((locked.version.clone(), norm_src, peer_edges.clone()))
                            .or_default()
                            .insert(imp.clone());
                    }
                } else {
                    let norm_src =
                        normalize_locked_source(raw_source, ".", canonical_root, &member_rel_set);
                    if let Some(ws_rel) = norm_src.strip_prefix("workspace:") {
                        seen_workspace_rels.insert(ws_rel.to_owned());
                    }
                    let entry = groups
                        .entry((locked.version.clone(), norm_src, peer_edges))
                        .or_default();
                    if importers.is_empty() {
                        entry.insert(".".to_string());
                    } else {
                        entry.extend(importers.iter().cloned());
                    }
                }
            };

        if !lockfile.workspace_packages.is_empty() {
            let fallback_root: BTreeSet<String> = BTreeSet::from([".".to_string()]);
            for (pkg_key, locked) in &lockfile.workspace_packages {
                if locked.name != *singleton_name {
                    continue;
                }
                let importers = importers_by_pkg_key
                    .get(pkg_key.as_str())
                    .unwrap_or(&fallback_root);
                record_locked_package(&mut groups, &mut seen_workspace_rels, locked, importers);
            }
        } else {
            let root_set: BTreeSet<String> = BTreeSet::from([".".to_string()]);
            for locked in &lockfile.packages {
                if locked.name != *singleton_name {
                    continue;
                }
                record_locked_package(&mut groups, &mut seen_workspace_rels, locked, &root_set);
            }
        }

        if let Some(local_members) = local_members_by_name.get(singleton_name.as_str()) {
            for (ver, rel) in local_members {
                if seen_workspace_rels.contains(rel.as_str()) {
                    continue;
                }
                groups
                    .entry((ver.clone(), format!("workspace:{rel}"), Vec::new()))
                    .or_default()
                    .insert(rel.clone());
            }
        }

        if groups.len() <= 1 {
            continue;
        }

        let distinct_versions: BTreeSet<&str> = groups.keys().map(|(v, _, _)| v.as_str()).collect();
        let distinct_sources: BTreeSet<&str> = groups.keys().map(|(_, s, _)| s.as_str()).collect();
        let mut peers_by_version_source: HashMap<(&str, &str), HashSet<&[String]>> = HashMap::new();
        for (v, s, peers) in groups.keys() {
            peers_by_version_source
                .entry((v.as_str(), s.as_str()))
                .or_default()
                .insert(peers.as_slice());
        }
        let has_peer_context_split = peers_by_version_source.values().any(|set| set.len() > 1);

        let mut split_kinds = Vec::new();
        if distinct_versions.len() > 1 {
            split_kinds.push("version");
        }
        if distinct_sources.len() > 1 {
            split_kinds.push("source_identity");
        }
        if has_peer_context_split {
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
                |((version, source, peer_edges), importers)| SingletonInstanceDetail {
                    version,
                    source,
                    peer_edges,
                    importers: importers.into_iter().collect(),
                },
            )
            .collect();

        let summary_instances = instances
            .iter()
            .map(|inst| {
                if inst.peer_edges.is_empty() {
                    format!("{} ({})", inst.version, inst.source)
                } else {
                    format!(
                        "{} ({}, peers:[{}])",
                        inst.version,
                        inst.source,
                        inst.peer_edges.join(", ")
                    )
                }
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

fn canonical_peer_edge_signature(locked: &lpm_lockfile::LockedPackage) -> Vec<String> {
    let mut peers: Vec<String> = locked
        .peer_edges
        .iter()
        .map(|pe| match pe.target_wrapper_id.as_deref() {
            Some(wrapper) => format!(
                "{}={}@{}[{}]",
                pe.local_name, pe.target_name, pe.target_version, wrapper
            ),
            None => format!("{}={}@{}", pe.local_name, pe.target_name, pe.target_version),
        })
        .collect();
    peers.sort();
    peers.dedup();
    peers
}

fn normalize_locked_source(
    raw_source: Option<&str>,
    importer_rel: &str,
    canonical_root: &Path,
    member_rel_set: &HashSet<String>,
) -> String {
    let Some(raw) = raw_source else {
        return "registry".to_string();
    };
    if let Some(rel) = raw
        .strip_prefix("directory+")
        .or_else(|| raw.strip_prefix("link+"))
        && !is_unc_or_device_path(rel)
    {
        let base_dir = if importer_rel.is_empty() || importer_rel == "." {
            canonical_root.to_path_buf()
        } else {
            canonical_root.join(importer_rel)
        };
        let resolved = base_dir.join(rel);
        if let Some(canon) = safe_canonicalize_confined(&resolved, canonical_root)
            && let Ok(ws_rel) = canon.strip_prefix(canonical_root)
        {
            let posix = to_posix_rel_path(ws_rel);
            if member_rel_set.contains(&posix) {
                return format!("workspace:{posix}");
            }
            return format!("local:{posix}");
        }
    }
    // Preserve registry/tarball/git path so distinct registries sharing one
    // host (e.g. `https://repo.test/team-a/` vs `/team-b/`) remain distinct
    // while scrubbing embedded userinfo, query tokens, and fragments.
    scrub_url_credentials_preserving_path(raw)
}

fn scrub_url_credentials_preserving_path(raw: &str) -> String {
    let Some((prefix, url_body)) = split_url_scheme_prefix(raw) else {
        // Git shorthand forms (`github:org/repo#sha`, `gitlab:...`, `bitbucket:...`)
        // carry commit refs in `#fragment` — preserve them via safe identity if no
        // userinfo/query exists, otherwise scrub cleanly.
        return lpm_lockfile::safe_source_identity(raw);
    };
    let (before_frag, fragment) = match url_body.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url_body, None),
    };
    let (clean_url, query) = match before_frag.split_once('?') {
        Some((u, q)) => (u, Some(q)),
        None => (before_frag, None),
    };
    let scrubbed = match clean_url.split_once('/') {
        Some((authority, path)) => {
            let host_port = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            let trimmed_path = path.trim_end_matches('/');
            if trimmed_path.is_empty() {
                host_port.to_owned()
            } else {
                format!("{host_port}/{trimmed_path}")
            }
        }
        None => clean_url
            .rsplit_once('@')
            .map_or(clean_url, |(_, host)| host)
            .to_owned(),
    };
    let mut out = format!("{prefix}{scrubbed}");
    // Hash non-empty query strings instead of dropping them so `?build=1` vs
    // `?build=2` stay distinct while embedded `?token=secret` values never leak.
    if let Some(q) = query
        && !q.is_empty()
    {
        let digest = Sha256::digest(q.as_bytes());
        let mut hex = String::with_capacity(12);
        for b in &digest[..6] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        out.push_str("?q=");
        out.push_str(&hex);
    }
    // Preserve `#<commit-or-ref>` on git URLs so two commits of the same repo
    // do not collapse into one singleton source identity.
    let is_git_scheme = prefix.starts_with("git+")
        || prefix.eq_ignore_ascii_case("git://")
        || prefix.eq_ignore_ascii_case("ssh://");
    if is_git_scheme
        && let Some(frag) = fragment
        && !frag.is_empty()
    {
        out.push('#');
        out.push_str(frag);
    }
    out
}

fn split_url_scheme_prefix(raw: &str) -> Option<(&str, &str)> {
    let idx = raw.find("://")?;
    let scheme = &raw[..idx];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some((&raw[..idx + 3], &raw[idx + 3..]))
}

fn redact_specifier_credentials(spec: &str) -> String {
    if split_url_scheme_prefix(spec).is_some() {
        return scrub_url_credentials_preserving_path(spec);
    }
    // Also handle `npm:pkg@https://user:pass@host/tar.tgz?token=secret` or
    // `git+https://...`.
    if let Some(pos) = spec.find("://") {
        let scheme_start = spec[..pos]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |i| i + 1);
        let before = &spec[..scheme_start];
        let url_part = &spec[scheme_start..];
        if split_url_scheme_prefix(url_part).is_some() {
            return format!(
                "{before}{}",
                scrub_url_credentials_preserving_path(url_part)
            );
        }
    }
    spec.to_owned()
}

fn detect_stale_lockfile_importers(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    lockfile: &lpm_lockfile::Lockfile,
) -> Vec<String> {
    let catalogs = &workspace.root_package.catalogs;
    let to_btree = |map: &HashMap<String, String>| -> BTreeMap<String, String> {
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };

    let check_pkg = |rel: &str, pkg: &lpm_workspace::PackageJson, is_root: bool| -> bool {
        let has_deps = !pkg.dependencies.is_empty()
            || !pkg.dev_dependencies.is_empty()
            || !pkg.optional_dependencies.is_empty()
            || !pkg.peer_dependencies.is_empty();
        // Reuse the installer's exact per-importer merged `(root + member)`
        // override reference expansion and unsupported-value filtering so both
        // root overrides and member-specific overrides stay in exact parity.
        let live_ov = lpm_cli_install::install::compute_importer_override_snapshots(workspace, pkg);
        let has_live_overrides = match &live_ov {
            Ok(ov) => {
                !ov.overrides.is_empty()
                    || !ov.resolutions.is_empty()
                    || !ov.pnpm_overrides.is_empty()
                    || !ov.lpm_overrides.is_empty()
            }
            Err(_) => true,
        };
        let Some(snapshot) = lockfile.importers.get(rel) else {
            if is_root && !has_deps {
                // When root has no deps of its own, `lpm install` may omit `.`
                // and record effective root overrides on each member snapshot
                // (checked individually when iterating members below).
                return has_live_overrides && lockfile.importers.is_empty();
            }
            return has_deps;
        };
        if to_btree(&pkg.dependencies) != snapshot.dependencies
            || to_btree(&pkg.dev_dependencies) != snapshot.dev_dependencies
            || to_btree(&pkg.optional_dependencies) != snapshot.optional_dependencies
            || to_btree(&pkg.peer_dependencies) != snapshot.peer_dependencies
        {
            return true;
        }
        // Check catalog drift for every `catalog:` dependency declared by this importer.
        let all_deps = pkg
            .dependencies
            .iter()
            .chain(pkg.dev_dependencies.iter())
            .chain(pkg.optional_dependencies.iter())
            .chain(pkg.peer_dependencies.iter());
        for (dep_key, dep_spec) in all_deps {
            if let Some(cat_rest) = dep_spec.trim().strip_prefix("catalog:") {
                let cat_name = if cat_rest.trim().is_empty() {
                    "default"
                } else {
                    cat_rest.trim()
                };
                let live_val = catalogs
                    .get(cat_name)
                    .and_then(|c| c.get(dep_key))
                    .map(String::as_str);
                let locked_val = snapshot
                    .catalogs
                    .get(cat_name)
                    .and_then(|c| c.get(dep_key))
                    .map(String::as_str);
                if live_val != locked_val {
                    return true;
                }
            }
        }
        // Check effective merged `(root + importer)` overrides on every locked importer.
        let Ok(ref ov) = live_ov else {
            return true;
        };
        if ov.overrides != snapshot.overrides
            || ov.resolutions != snapshot.resolutions
            || ov.pnpm_overrides != snapshot.pnpm_overrides
            || ov.lpm_overrides != snapshot.lpm_overrides
        {
            return true;
        }
        false
    };

    let mut stale = Vec::new();
    let mut root_is_member = false;
    for member in &workspace.members {
        let rel = relative_posix_path(canonical_root, &member.path);
        let is_root = rel == ".";
        if is_root {
            root_is_member = true;
        }
        if check_pkg(&rel, &member.package, is_root) {
            stale.push(rel);
        }
    }
    if !root_is_member && check_pkg(".", &workspace.root_package, true) {
        stale.push(".".to_string());
    }
    stale.sort();
    stale.dedup();
    stale
}

fn compare_versions_best_effort(a: &str, b: &str) -> std::cmp::Ordering {
    match (lpm_semver::Version::parse(a), lpm_semver::Version::parse(b)) {
        (Ok(va), Ok(vb)) => va.cmp(&vb),
        _ => a.cmp(b),
    }
}

// ─── Circular Workspace Dependencies ───────────────────────────────

fn check_circular_workspace_deps(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    member_rel_dirs: &[String],
    member_names: &[String],
    catalogs: &HashMap<String, HashMap<String, String>>,
    severity: WorkspaceRuleSeverity,
    policy_source: &'static str,
) -> Vec<CircularDependencyViolation> {
    let n = workspace.members.len();
    let member_by_dir: HashMap<&str, usize> = member_rel_dirs
        .iter()
        .enumerate()
        .map(|(i, rel)| (rel.as_str(), i))
        .collect();
    let mut members_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, name) in member_names.iter().enumerate() {
        members_by_name.entry(name.as_str()).or_default().push(i);
    }

    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (src_idx, member) in workspace.members.iter().enumerate() {
        let all_deps = member
            .package
            .dependencies
            .iter()
            .chain(member.package.dev_dependencies.iter())
            .chain(member.package.optional_dependencies.iter())
            .chain(member.package.peer_dependencies.iter());
        for (dep_key, dep_spec) in all_deps {
            if let Some(dst_idx) = resolve_manifest_dep_to_member(
                &member.path,
                canonical_root,
                dep_key,
                dep_spec,
                &member_by_dir,
                &members_by_name,
                catalogs,
            ) {
                adj[src_idx].insert(dst_idx);
                continue;
            }
            // Bare name match: only treat as a local workspace edge when the
            // requested spec resolves locally (`workspace:` or matches the local
            // member's version).
            let expanded = expand_catalog_spec(dep_key, dep_spec, catalogs);
            if let Some(candidates) = members_by_name.get(dep_key.as_str()) {
                for &dst_idx in candidates {
                    if manifest_spec_resolves_to_local_member(
                        expanded,
                        workspace.members[dst_idx].package.version.as_deref(),
                    ) {
                        adj[src_idx].insert(dst_idx);
                    }
                }
            }
        }
    }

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
            let cycle: Vec<String> = indices.iter().map(|&i| member_names[i].clone()).collect();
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

fn manifest_spec_resolves_to_local_member(spec: &str, local_version: Option<&str>) -> bool {
    let trimmed = spec.trim();
    if trimmed.starts_with("workspace:") {
        return true;
    }
    if trimmed.starts_with("npm:")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("git+")
    {
        return false;
    }
    let Some(ver_str) = local_version else {
        return true;
    };
    let Ok(local_ver) = lpm_semver::Version::parse(ver_str) else {
        return true;
    };
    match lpm_semver::VersionReq::parse(trimmed) {
        Ok(req) => req.matches(&local_ver),
        Err(_) => true,
    }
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

// ─── Glob-Based `[[workspace.boundaries]]` ─────────────────────────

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
    from_path_matcher: GlobMatcher,
    from_name_matcher: GlobMatcher,
    deny_matcher: GlobMatcher,
    deny_path_matcher: GlobMatcher,
}

impl CompiledBoundaryRule<'_> {
    fn matches_from_member(&self, rel_dir: &str, pkg_name: &str) -> bool {
        self.from_path_matcher.is_match(rel_dir) || self.from_name_matcher.is_match(pkg_name)
    }

    fn matches_deny_member(&self, rel_dir: &str, pkg_name: &str) -> bool {
        self.matches_workspace_path(rel_dir) || self.deny_matcher.is_match(pkg_name)
    }

    fn matches_workspace_path(&self, ws_path: &str) -> bool {
        if self.deny_path_matcher.is_match(ws_path) {
            return true;
        }
        let mut cursor = ws_path;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            if self.deny_path_matcher.is_match(parent) {
                return true;
            }
            cursor = parent;
        }
        false
    }
}

fn compile_glob_matcher(raw: &str, case_insensitive: bool) -> Result<GlobMatcher, LpmError> {
    let norm = normalize_boundary_glob(raw);
    GlobBuilder::new(&norm)
        .literal_separator(true)
        .case_insensitive(case_insensitive)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|err| LpmError::Config(format!("invalid workspace boundary glob `{raw}`: {err}")))
}

fn parse_aliased_pkg_name(rest: &str) -> Option<&str> {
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

/// Verify that every path component of `rel_dir` inside `canonical_root` is a
/// real directory (never a symlink) and stays confined inside `canonical_root`.
fn verified_no_symlink_subdir(canonical_root: &Path, rel_dir: &str) -> Option<PathBuf> {
    if rel_dir == "." {
        return Some(canonical_root.to_path_buf());
    }
    let mut cursor = canonical_root.to_path_buf();
    for seg in rel_dir.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        cursor.push(seg);
        let meta = cursor.symlink_metadata().ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    let canon = cursor.canonicalize().ok()?;
    canon.starts_with(canonical_root).then_some(canon)
}

/// Normalize a workspace-relative POSIX path for directory-map lookup (lowercased
/// on macOS/Windows where paths are case-insensitive).
#[inline]
fn normalize_dir_key(path: &str, path_ci: bool) -> String {
    if path_ci {
        path.to_ascii_lowercase()
    } else {
        path.to_owned()
    }
}

fn find_owning_member_by_dir_map(
    member_by_dir: &HashMap<String, usize>,
    target_rel_posix: &str,
    path_ci: bool,
) -> Option<usize> {
    let key = normalize_dir_key(target_rel_posix, path_ci);
    if let Some(&idx) = member_by_dir.get(key.as_str()) {
        return Some(idx);
    }
    let mut cursor = key.as_str();
    while let Some((parent, _)) = cursor.rsplit_once('/') {
        if let Some(&idx) = member_by_dir.get(parent) {
            return Some(idx);
        }
        cursor = parent;
    }
    member_by_dir.get(".").copied()
}

type DirCanonCache = HashMap<String, Option<Result<String, ()>>>;
type PathCanonCache = HashMap<String, Vec<Result<String, ()>>>;

/// Cached canonicalization of a workspace-relative path to catch symlinks
/// anywhere in the path (inside the member pointing to workspace root / ancestor,
/// at workspace root itself, or outside the member pointing into a denied member).
/// Returns ALL distinct symlink/canonical targets across ambiguous extensions so
/// a decoy regular `.ts` or `.js` file can never hide a symlinked sibling.
fn canonicalize_workspace_rel_cached(
    canonical_root: &Path,
    ws_rel_path: &str,
    dir_cache: &mut DirCanonCache,
    path_cache: &mut PathCanonCache,
) -> Vec<Result<String, ()>> {
    if let Some(cached) = path_cache.get(ws_rel_path) {
        return cached.clone();
    }
    let result = canonicalize_workspace_rel_uncached(canonical_root, ws_rel_path, dir_cache);
    path_cache.insert(ws_rel_path.to_owned(), result.clone());
    result
}

enum LeafSymlinkProbe {
    Symlink(Result<String, ()>),
    RegularFile,
    NotFoundOrDir,
}

fn inspect_leaf_path(canonical_root: &Path, host_path: &Path) -> LeafSymlinkProbe {
    let Ok(meta) = host_path.symlink_metadata() else {
        return LeafSymlinkProbe::NotFoundOrDir;
    };
    if meta.file_type().is_symlink() {
        return LeafSymlinkProbe::Symlink(
            match safe_canonicalize_confined(host_path, canonical_root) {
                Some(canon) => match canon.strip_prefix(canonical_root) {
                    Ok(rel) => Ok(to_posix_rel_path(rel)),
                    Err(_) => Err(()),
                },
                None => Err(()),
            },
        );
    }
    if meta.is_file() {
        LeafSymlinkProbe::RegularFile
    } else {
        LeafSymlinkProbe::NotFoundOrDir
    }
}

fn is_ts_remappable_js_ext(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".jsx")
}

fn has_recognized_module_ext(path: &str) -> bool {
    path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
        || path.ends_with(".js")
        || path.ends_with(".jsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".d.ts")
        || path.ends_with(".d.mts")
        || path.ends_with(".d.cts")
        || path.ends_with(".json")
        || path.ends_with(".node")
}

fn push_unique_canon_result(out: &mut Vec<Result<String, ()>>, item: Result<String, ()>) {
    if !out.contains(&item) {
        out.push(item);
    }
}

fn probe_leaf_symlinks(
    canonical_root: &Path,
    joined: &str,
    skip_exact: bool,
    exact_already_regular: bool,
    out: &mut Vec<Result<String, ()>>,
) {
    let exact_is_regular = if exact_already_regular {
        true
    } else if !skip_exact {
        match inspect_leaf_path(canonical_root, &canonical_root.join(joined)) {
            LeafSymlinkProbe::Symlink(res) => {
                push_unique_canon_result(out, res);
                false
            }
            LeafSymlinkProbe::RegularFile => true,
            LeafSymlinkProbe::NotFoundOrDir => false,
        }
    } else {
        false
    };

    // TypeScript ESM remaps `.js`/`.mjs`/`.cjs`/`.jsx` to sibling `.ts`/`.tsx`/`.d.ts`,
    // even when a regular `.js` file also exists beside a symlinked `.ts` file.
    for (js_ext, ts_exts) in [
        (".js", &[".ts", ".tsx", ".d.ts"][..]),
        (".mjs", &[".mts", ".d.mts", ".ts", ".d.ts"][..]),
        (".cjs", &[".cts", ".d.cts", ".ts", ".d.ts"][..]),
        (".jsx", &[".tsx"][..]),
    ] {
        if let Some(stem) = joined.strip_suffix(js_ext) {
            for ts_ext in ts_exts {
                if let LeafSymlinkProbe::Symlink(res) = inspect_leaf_path(
                    canonical_root,
                    &canonical_root.join(format!("{stem}{ts_ext}")),
                ) {
                    push_unique_canon_result(out, res);
                }
            }
        }
    }

    // Only short-circuit extension and `/index.*` probing when the exact path
    // is already a regular file with a recognized module extension (so an
    // extensionless 0-byte decoy regular file cannot hide `decoy.ts` / `decoy.js`).
    if exact_is_regular && has_recognized_module_ext(joined) {
        return;
    }

    // Never stop early on a regular file during extension or index probes:
    // a decoy regular `foo.ts` must not hide a symlinked `foo.js` or `foo.json`
    // that Node loads at runtime.
    for ext in [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".d.mts", ".d.cts",
        ".json", ".node",
    ] {
        if let LeafSymlinkProbe::Symlink(res) = inspect_leaf_path(
            canonical_root,
            &canonical_root.join(format!("{joined}{ext}")),
        ) {
            push_unique_canon_result(out, res);
        }
    }
    let trimmed = joined.trim_end_matches('/');
    for idx in [
        "index.ts",
        "index.tsx",
        "index.mts",
        "index.cts",
        "index.js",
        "index.jsx",
        "index.mjs",
        "index.cjs",
        "index.d.ts",
        "index.json",
        "index.node",
    ] {
        if let LeafSymlinkProbe::Symlink(res) = inspect_leaf_path(
            canonical_root,
            &canonical_root.join(format!("{trimmed}/{idx}")),
        ) {
            push_unique_canon_result(out, res);
        }
    }
}

fn canonicalize_workspace_rel_uncached(
    canonical_root: &Path,
    ws_rel_path: &str,
    dir_cache: &mut DirCanonCache,
) -> Vec<Result<String, ()>> {
    let mut out: Vec<Result<String, ()>> = Vec::new();
    // 1. Check the full path first when it exists directly.
    let exact_was_regular =
        match inspect_leaf_path(canonical_root, &canonical_root.join(ws_rel_path)) {
            LeafSymlinkProbe::Symlink(res) => {
                push_unique_canon_result(&mut out, res);
                false
            }
            LeafSymlinkProbe::RegularFile => true,
            LeafSymlinkProbe::NotFoundOrDir => false,
        };

    // 2. Canonicalize the parent directory via cache (O(unique dirs), handles
    //    workspace-root symlinks like `../../../rootlink` as well as extensionless
    //    imports like `./ws/apps/web/src/secret` or `../../../tools/websrc/leak`).
    let (parent_rel, leaf) = match ws_rel_path.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", ws_rel_path),
    };
    if parent_rel.is_empty() {
        if !exact_was_regular || is_ts_remappable_js_ext(leaf) || !has_recognized_module_ext(leaf) {
            probe_leaf_symlinks(canonical_root, leaf, true, exact_was_regular, &mut out);
        }
        return out;
    }
    let resolved_parent = if let Some(cached) = dir_cache.get(parent_rel) {
        cached.clone()
    } else {
        let host_dir = canonical_root.join(parent_rel);
        let computed = match safe_canonicalize_confined(&host_dir, canonical_root) {
            Some(canon) => match canon.strip_prefix(canonical_root) {
                Ok(rel) => Some(Ok(to_posix_rel_path(rel))),
                Err(_) => Some(Err(())),
            },
            None if host_dir.symlink_metadata().is_ok() => Some(Err(())),
            None => {
                // Walk up until an existing ancestor dir is found so extensionless
                // paths through a directory symlink to a non-existent subdir still resolve.
                let mut ancestor = parent_rel;
                let mut tail_parts: Vec<&str> = Vec::new();
                let mut found: Option<Result<String, ()>> = None;
                while let Some((up, seg)) = ancestor.rsplit_once('/') {
                    tail_parts.push(seg);
                    let up_host = canonical_root.join(up);
                    if up_host.symlink_metadata().is_ok() {
                        found = Some(match safe_canonicalize_confined(&up_host, canonical_root) {
                            Some(canon) => match canon.strip_prefix(canonical_root) {
                                Ok(rel) => {
                                    let mut base = to_posix_rel_path(rel);
                                    for part in tail_parts.iter().rev() {
                                        if base.is_empty() {
                                            base.push_str(part);
                                        } else {
                                            base.push('/');
                                            base.push_str(part);
                                        }
                                    }
                                    Ok(base)
                                }
                                Err(_) => Err(()),
                            },
                            None => Err(()),
                        });
                        break;
                    }
                    ancestor = up;
                }
                if found.is_none() && !ancestor.is_empty() {
                    tail_parts.push(ancestor);
                    let first = tail_parts.last().copied().unwrap_or("");
                    if !first.is_empty() && canonical_root.join(first).symlink_metadata().is_ok() {
                        found = Some(
                            match safe_canonicalize_confined(
                                &canonical_root.join(first),
                                canonical_root,
                            ) {
                                Some(canon) => match canon.strip_prefix(canonical_root) {
                                    Ok(rel) => {
                                        let mut base = to_posix_rel_path(rel);
                                        for part in tail_parts.iter().rev().skip(1) {
                                            if base.is_empty() {
                                                base.push_str(part);
                                            } else {
                                                base.push('/');
                                                base.push_str(part);
                                            }
                                        }
                                        Ok(base)
                                    }
                                    Err(_) => Err(()),
                                },
                                None => Err(()),
                            },
                        );
                    }
                }
                found
            }
        };
        dir_cache.insert(parent_rel.to_owned(), computed.clone());
        computed
    };

    match resolved_parent {
        Some(Ok(canon_parent)) => {
            let joined = if canon_parent.is_empty() {
                leaf.to_owned()
            } else {
                format!("{canon_parent}/{leaf}")
            };
            let same_as_original = joined == ws_rel_path;
            if same_as_original
                && exact_was_regular
                && has_recognized_module_ext(&joined)
                && !is_ts_remappable_js_ext(&joined)
            {
                push_unique_canon_result(&mut out, Ok(joined));
                return out;
            }
            if !same_as_original {
                push_unique_canon_result(&mut out, Ok(joined.clone()));
            }
            probe_leaf_symlinks(
                canonical_root,
                &joined,
                same_as_original,
                same_as_original && exact_was_regular,
                &mut out,
            );
            if out.is_empty() {
                push_unique_canon_result(&mut out, Ok(joined));
            }
            out
        }
        Some(Err(())) => {
            push_unique_canon_result(&mut out, Err(()));
            out
        }
        None => out,
    }
}

const EXPORT_TARGETS_MAX_DEPTH: usize = 16;
const EXPORT_TARGETS_MAX_LEAVES: usize = 128;
const WHOLE_MANIFEST_EXPORT_MAX_LEAVES: usize = 16_384;

fn collect_export_strings_with_cap(
    val: &serde_json::Value,
    depth: usize,
    max_leaves: usize,
    out: &mut Vec<String>,
    truncated: &mut bool,
) {
    if depth > EXPORT_TARGETS_MAX_DEPTH {
        *truncated = true;
        return;
    }
    match val {
        serde_json::Value::String(s) if !s.is_empty() => {
            if out.len() >= max_leaves {
                *truncated = true;
                return;
            }
            out.push(s.clone());
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_export_strings_with_cap(item, depth + 1, max_leaves, out, truncated);
                if *truncated {
                    return;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_export_strings_with_cap(v, depth + 1, max_leaves, out, truncated);
                if *truncated {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn resolve_manifest_entrypoint_to_workspace(
    canonical_root: &Path,
    base_dir_ws: &str,
    raw: &str,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_unc_or_device_path(trimmed) {
        return None;
    }
    let is_win_drive = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && matches!(trimmed.as_bytes()[2], b'/' | b'\\');
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || is_win_drive {
        return resolve_absolute_path_in_workspace(trimmed, canonical_root);
    }
    resolve_member_relative_to_workspace(base_dir_ws, trimmed)
        .or_else(|| resolve_relative_with_bounce_back(canonical_root, base_dir_ws, trimmed))
}

/// Extract target strings matching `subpath_key` from a `package.json`
/// `"exports"` value. Returns `true` if traversal was truncated by depth or
/// leaf limits so callers can fail closed.
fn extract_export_targets_for_self_ref(
    value: &serde_json::Value,
    subpath_key: &str,
    out: &mut Vec<String>,
) -> bool {
    let mut truncated = false;
    match value {
        serde_json::Value::String(s) if subpath_key == "." && !s.is_empty() => {
            out.push(s.clone());
        }
        serde_json::Value::Array(arr) if subpath_key == "." => {
            for item in arr {
                collect_export_strings_with_cap(
                    item,
                    0,
                    EXPORT_TARGETS_MAX_LEAVES,
                    out,
                    &mut truncated,
                );
                if truncated {
                    break;
                }
            }
        }
        serde_json::Value::Object(map) => {
            let is_subpath_map = map.keys().any(|k| k == "." || k.starts_with("./"));
            if !is_subpath_map {
                if subpath_key == "." {
                    collect_export_strings_with_cap(
                        value,
                        0,
                        EXPORT_TARGETS_MAX_LEAVES,
                        out,
                        &mut truncated,
                    );
                }
                return truncated;
            }
            if let Some(exact) = map.get(subpath_key) {
                collect_export_strings_with_cap(
                    exact,
                    0,
                    EXPORT_TARGETS_MAX_LEAVES,
                    out,
                    &mut truncated,
                );
            } else {
                for (pat, val) in map {
                    let Some((prefix, suffix)) = pat.split_once('*') else {
                        continue;
                    };
                    if suffix.contains('*')
                        || subpath_key.len() < prefix.len() + suffix.len()
                        || !subpath_key.starts_with(prefix)
                        || !subpath_key.ends_with(suffix)
                    {
                        continue;
                    }
                    let wildcard = &subpath_key[prefix.len()..subpath_key.len() - suffix.len()];
                    let mut raw = Vec::new();
                    collect_export_strings_with_cap(
                        val,
                        0,
                        EXPORT_TARGETS_MAX_LEAVES,
                        &mut raw,
                        &mut truncated,
                    );
                    for item in raw {
                        if let Some(expanded) =
                            lpm_ast::edges::expand_wildcard_bounded(&item, wildcard)
                        {
                            out.push(expanded);
                        }
                    }
                    if truncated {
                        break;
                    }
                }
            }
        }
        _ => {}
    }
    truncated
}

fn collect_all_export_targets(value: &serde_json::Value, out: &mut Vec<String>) -> bool {
    let mut truncated = false;
    collect_export_strings_with_cap(
        value,
        0,
        WHOLE_MANIFEST_EXPORT_MAX_LEAVES,
        out,
        &mut truncated,
    );
    truncated
}

fn has_active_package_exports(scan: &MemberEdgeScan) -> bool {
    matches!(
        scan.package_exports,
        Some(
            serde_json::Value::Object(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::String(_)
        )
    )
}

fn collect_self_ref_workspace_targets(
    canonical_root: &Path,
    src_rel_dir: &str,
    subpath: Option<&str>,
    scan: &MemberEdgeScan,
    virtual_root_anchors: &[VirtualDirAnchor],
    path_ci: bool,
) -> (Vec<String>, bool) {
    let subpath_key = match subpath {
        Some(s) if !s.is_empty() => format!("./{}", s.trim_start_matches("./")),
        _ => ".".to_string(),
    };
    let mut raw_targets = Vec::new();
    let mut truncated = false;
    if let Some(ref exp) = scan.package_exports
        && has_active_package_exports(scan)
    {
        truncated = extract_export_targets_for_self_ref(exp, &subpath_key, &mut raw_targets);
    }
    // Always include `package.json` `main`/`module`/`source`/`types` for root
    // lookups (`subpath.is_none()`), because Node.js CJS `require('..')` uses
    // `main` even when `"exports"` is also declared.
    if subpath.is_none() {
        for ep in &scan.package_entrypoints {
            if !raw_targets.iter().any(|existing| existing == ep) {
                raw_targets.push(ep.clone());
            }
        }
    }
    if raw_targets.is_empty()
        && !has_active_package_exports(scan)
        && let Some(s) = subpath
    {
        raw_targets.push(format!("./{s}"));
    }
    let mut out = Vec::new();
    for raw_t in raw_targets {
        if let Some(ws_rel) =
            resolve_manifest_entrypoint_to_workspace(canonical_root, src_rel_dir, &raw_t)
            && !out.contains(&ws_rel)
        {
            out.push(ws_rel);
        }
        for anchor in virtual_root_anchors {
            if let Some(virt_ws) =
                resolve_manifest_entrypoint_to_workspace(canonical_root, &anchor.dir_ws, &raw_t)
            {
                let remapped = remap_virtual_anchor_target(virt_ws, anchor, path_ci);
                if !out.contains(&remapped) {
                    out.push(remapped);
                }
            }
        }
    }
    (out, truncated)
}

struct ParsedNestedPkgFile {
    exports_value: Option<serde_json::Value>,
    legacy_entrypoints: Vec<String>,
    escaped_manifest_targets: Vec<(String, String, String)>,
    subpath_imports: Option<Arc<SubpathImportsMap>>,
    imports_error: Option<String>,
    file_error: Option<String>,
}

struct NestedPackageInspection {
    resolved_targets: Vec<(String, String)>,
    raw_targets: Vec<String>,
    escaped_manifest_targets: Vec<(String, String, String)>,
    subpath_imports: Option<Arc<SubpathImportsMap>>,
    error: Option<String>,
}

type NestedPkgCache = HashMap<String, Option<Arc<ParsedNestedPkgFile>>>;

/// Read and parse a nested `package.json` ONCE per `dir_ws_rel` (sharing
/// `subpath_imports` via `Arc` so importing many subpaths never duplicates the
/// manifest's `imports` map), then resolve entrypoints for `subpath`. Fails
/// closed on oversized, unreadable, malformed, escaping-symlink, or truncated
/// manifests.
fn read_nested_package_json_entrypoints_cached(
    canonical_root: &Path,
    dir_host: &Path,
    dir_ws_rel: &str,
    subpath: Option<&str>,
    cache: &mut NestedPkgCache,
) -> Option<NestedPackageInspection> {
    let parsed = if let Some(hit) = cache.get(dir_ws_rel) {
        hit.clone()?
    } else {
        let computed = read_nested_package_json_file_uncached(canonical_root, dir_host, dir_ws_rel)
            .map(Arc::new);
        cache.insert(dir_ws_rel.to_owned(), computed.clone());
        computed?
    };

    if let Some(ref file_err) = parsed.file_error {
        return Some(NestedPackageInspection {
            resolved_targets: Vec::new(),
            raw_targets: Vec::new(),
            escaped_manifest_targets: parsed.escaped_manifest_targets.clone(),
            subpath_imports: None,
            error: Some(file_err.clone()),
        });
    }

    let pkg_ws_file = join_workspace_rel(dir_ws_rel, "package.json");
    let subpath_key = match subpath {
        Some(s) if !s.is_empty() => format!("./{}", s.trim_start_matches("./")),
        _ => ".".to_string(),
    };
    let mut raw_targets = Vec::new();
    let mut truncated = false;
    if let Some(ref exp) = parsed.exports_value {
        truncated = extract_export_targets_for_self_ref(exp, &subpath_key, &mut raw_targets);
    }
    if subpath.is_none() {
        for s in &parsed.legacy_entrypoints {
            if !raw_targets.iter().any(|existing| existing == s) {
                raw_targets.push(s.clone());
            }
        }
    }
    let mut resolved_targets = Vec::new();
    for raw in &raw_targets {
        if let Some(target_ws) =
            resolve_manifest_entrypoint_to_workspace(canonical_root, dir_ws_rel, raw)
        {
            resolved_targets.push((raw.clone(), target_ws));
        }
    }
    let error = parsed.imports_error.clone().or_else(|| {
        truncated.then(|| {
            format!(
                "nested manifest `{pkg_ws_file}` `exports` exceeded traversal cap ({EXPORT_TARGETS_MAX_LEAVES} leaves)"
            )
        })
    });
    Some(NestedPackageInspection {
        resolved_targets,
        raw_targets,
        escaped_manifest_targets: parsed.escaped_manifest_targets.clone(),
        subpath_imports: parsed.subpath_imports.clone(),
        error,
    })
}

fn read_nested_package_json_file_uncached(
    canonical_root: &Path,
    dir_host: &Path,
    dir_ws_rel: &str,
) -> Option<ParsedNestedPkgFile> {
    let pkg_path = dir_host.join("package.json");
    let meta = pkg_path.symlink_metadata().ok()?;
    let pkg_ws_file = join_workspace_rel(dir_ws_rel, "package.json");
    let mut escaped_manifest_targets: Vec<(String, String, String)> = Vec::new();
    let read_path = if meta.file_type().is_symlink() {
        let Some(canon) = safe_canonicalize_confined(&pkg_path, canonical_root) else {
            return Some(ParsedNestedPkgFile {
                exports_value: None,
                legacy_entrypoints: Vec::new(),
                escaped_manifest_targets,
                subpath_imports: None,
                imports_error: None,
                file_error: Some(format!(
                    "nested manifest `{pkg_ws_file}` is a symlink that escapes the workspace or exceeds symlink hop limits"
                )),
            });
        };
        if let Ok(canon_rel) = canon.strip_prefix(canonical_root) {
            let canon_posix = to_posix_rel_path(canon_rel);
            escaped_manifest_targets.push((
                pkg_ws_file.clone(),
                "symlink".to_string(),
                canon_posix,
            ));
        }
        if !canon.is_file() {
            return Some(ParsedNestedPkgFile {
                exports_value: None,
                legacy_entrypoints: Vec::new(),
                escaped_manifest_targets,
                subpath_imports: None,
                imports_error: None,
                file_error: Some(format!(
                    "nested manifest `{pkg_ws_file}` symlink does not point to a regular file"
                )),
            });
        }
        canon
    } else if meta.is_file() {
        let Some(canon) = safe_canonicalize_confined(&pkg_path, canonical_root) else {
            return Some(ParsedNestedPkgFile {
                exports_value: None,
                legacy_entrypoints: Vec::new(),
                escaped_manifest_targets,
                subpath_imports: None,
                imports_error: None,
                file_error: Some(format!(
                    "nested manifest `{pkg_ws_file}` could not be verified inside the workspace root"
                )),
            });
        };
        canon
    } else {
        return None;
    };

    let text =
        match lpm_common::read_text_file_capped(&read_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        {
            Ok(t) => t,
            Err(err) => {
                return Some(ParsedNestedPkgFile {
                    exports_value: None,
                    legacy_entrypoints: Vec::new(),
                    escaped_manifest_targets,
                    subpath_imports: None,
                    imports_error: None,
                    file_error: Some(format!(
                        "failed to read nested manifest `{pkg_ws_file}`: {err}"
                    )),
                });
            }
        };
    let val = match serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&text))
    {
        Ok(v) => v,
        Err(err) => {
            return Some(ParsedNestedPkgFile {
                exports_value: None,
                legacy_entrypoints: Vec::new(),
                escaped_manifest_targets,
                subpath_imports: None,
                imports_error: None,
                file_error: Some(format!(
                    "malformed JSON in nested manifest `{pkg_ws_file}`: {err}"
                )),
            });
        }
    };

    let (subpath_imports, imports_error) = match parse_subpath_imports_from_json_value(&val, true) {
        Ok(map) => (Some(Arc::new(map)), None),
        Err(err) => (None, Some(format!("`{pkg_ws_file}`: {err}"))),
    };

    let mut legacy_entrypoints = Vec::new();
    for field in ["source", "main", "module", "types", "typings"] {
        if let Some(s) = val.get(field).and_then(serde_json::Value::as_str)
            && !s.is_empty()
            && !legacy_entrypoints.iter().any(|existing| existing == s)
        {
            legacy_entrypoints.push(s.to_owned());
        }
    }

    Some(ParsedNestedPkgFile {
        exports_value: val.get("exports").cloned(),
        legacy_entrypoints,
        escaped_manifest_targets,
        subpath_imports,
        imports_error,
        file_error: None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VirtualDirAnchor {
    /// Virtual workspace-relative directory against which relative manifest
    /// entrypoints are resolved (e.g. `node_modules/@acme/core/src/feature` or
    /// `packages/checker/src/sym`).
    dir_ws: String,
    /// `Some((nm_pkg_root_ws, real_pkg_root_ws))` for synthetic
    /// `node_modules/<pkg>` anchors: targets staying inside `nm_pkg_root_ws`
    /// remap back to `real_pkg_root_ws`, while targets escaping
    /// `nm_pkg_root_ws` are emitted directly. `None` for real workspace
    /// symlink anchors, which always emit `virt_ws` as-is.
    pkg_root_remap: Option<(String, String)>,
}

fn remap_virtual_anchor_target(
    virt_ws: String,
    anchor: &VirtualDirAnchor,
    path_ci: bool,
) -> String {
    let Some((ref pkg_root_ws, ref real_pkg_root_ws)) = anchor.pkg_root_remap else {
        return virt_ws;
    };
    let trimmed_t = virt_ws.trim_end_matches('/');
    let trimmed_r = pkg_root_ws.trim_end_matches('/');
    let norm_t = normalize_dir_key(trimmed_t, path_ci);
    let norm_r = normalize_dir_key(trimmed_r, path_ci);
    if norm_t == norm_r {
        return real_pkg_root_ws.clone();
    }
    if norm_t
        .strip_prefix(norm_r.as_str())
        .is_some_and(|rest| rest.starts_with('/'))
        && let Some(tail) = trimmed_t.get(trimmed_r.len() + 1..)
    {
        return join_workspace_rel(real_pkg_root_ws, tail);
    }
    virt_ws
}

/// Virtual `node_modules/<pkg>[/<subpath>]` workspace-relative anchors across
/// every ancestor directory from the workspace root `"."` and `src_rel_dir`
/// through intermediate ancestors (covers root-hoisted, isolated per-member,
/// and intermediate `node_modules` layouts), carrying `real_pkg_root_ws` so
/// non-escaping targets always remap to the actual package root (which differs
/// from `src_rel_dir` for in-member `link:./vendor/lib` dependencies).
fn ancestor_virtual_node_modules_dirs(
    src_rel_dir: &str,
    real_pkg_root_ws: &str,
    pkg_name: &str,
    subpath: Option<&str>,
) -> Vec<VirtualDirAnchor> {
    let root_suffix = format!("node_modules/{pkg_name}");
    let dir_suffix = match subpath.map(|s| s.trim_end_matches('/')) {
        Some(sub) if !sub.is_empty() => format!("node_modules/{pkg_name}/{sub}"),
        _ => root_suffix.clone(),
    };
    let mut ancestors: Vec<&str> = Vec::new();
    ancestors.push(".");
    let mut cursor = src_rel_dir;
    loop {
        if !cursor.is_empty() && !ancestors.contains(&cursor) {
            ancestors.push(cursor);
        }
        if cursor == "." || cursor.is_empty() {
            break;
        }
        cursor = cursor.rsplit_once('/').map_or(".", |(parent, _)| parent);
    }
    ancestors
        .into_iter()
        .map(|anc| VirtualDirAnchor {
            dir_ws: join_workspace_rel(anc, &dir_suffix),
            pkg_root_remap: Some((
                join_workspace_rel(anc, &root_suffix),
                real_pkg_root_ws.to_owned(),
            )),
        })
        .collect()
}

/// Compute synthetic `node_modules/<pkg>` virtual anchors for a concrete
/// resolved target `target_ws` belonging to a package rooted at `base_ws`:
/// - Strictly inside `base_ws`: anchor at `Some(sub)`
/// - Equal to `base_ws`: anchor at `None` (package root)
/// - Outside `base_ws`: return `Vec::new()` (do not fabricate an anchor)
fn target_virtual_node_modules_dirs(
    src_rel_dir: &str,
    base_ws: &str,
    target_ws: &str,
    pkg_name: &str,
    path_ci: bool,
) -> Vec<VirtualDirAnchor> {
    let norm_root = |p: &str| -> String {
        let trimmed = p.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            String::new()
        } else {
            normalize_dir_key(trimmed, path_ci)
        }
    };
    if norm_root(target_ws) == norm_root(base_ws) {
        ancestor_virtual_node_modules_dirs(src_rel_dir, base_ws, pkg_name, None)
    } else if let Some(sub) = strip_member_subpath(target_ws, base_ws, path_ci) {
        let trimmed = sub.trim_end_matches('/');
        ancestor_virtual_node_modules_dirs(
            src_rel_dir,
            base_ws,
            pkg_name,
            (!trimmed.is_empty() && trimmed != ".").then_some(trimmed),
        )
    } else {
        Vec::new()
    }
}

const MAX_VIRTUAL_DIRS_PER_NODE: usize = 64;

type BridgeSeed = (String, bool, Vec<VirtualDirAnchor>);

#[derive(Default)]
struct BridgeScanState {
    /// Queued skipped-dir subpaths -> `(base_only, seen_virtual_anchors)`.
    /// `base_only` is `true` if ONLY reached via historical base self-reference
    /// (upgraded to `false` if later reached via a live edge).
    queued_subs: HashMap<String, (bool, HashSet<VirtualDirAnchor>)>,
    /// Scanned file paths -> `true` if ONLY evaluated under base-only rules.
    scanned_files_seen: HashMap<String, bool>,
    /// Inspected skipped-dir manifests -> `true` if ONLY inspected under
    /// historical `base_only` rules (upgraded to `false` on a live edge).
    checked_pkg_dirs: HashMap<String, bool>,
    nested_imports: NestedSubpathImportsOverlay,
    nested_import_errors: HashMap<String, String>,
    runtime_files_scanned: usize,
    decl_files_scanned: usize,
    total_bytes_scanned: u64,
    total_probes: usize,
    errors: Vec<(String, String)>,
}

struct BridgeScanOutput {
    /// `(member_rel_file, edges, base_only_rules)`.
    files: Vec<(String, Vec<lpm_ast::edges::ModuleEdge>, bool)>,
    /// Nested `package.json` or symlink targets inside skipped dirs that leave
    /// `src_idx`: `(source_file_ws, edge_class, raw_spec, target_ws, base_only_rules)`.
    manifest_escape_targets: Vec<(String, &'static str, String, String, bool)>,
}

fn is_declaration_file_path(path: &str) -> bool {
    path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts")
}

/// When a governed member imports an intra-member file inside a directory
/// skipped by the regular source walk (`dist/`, `build/`, `coverage/`,
/// `.cache/`, `.turbo/`, `.github/`, `.svn/`, `node_modules/`, `__pycache__/`,
/// etc.), parse ONLY those specific bridge files on demand (confined inside
/// `canonical_root`, non-symlink) so re-export bridges cannot launder forbidden
/// imports. Scans EVERY existing candidate (never lets `.d.ts` or decoy
/// `index.js` shadow runtime code or nested `package.json` targets), expands
/// nested manifests through the BFS queue, collects skipped-dir nested
/// `package.json#imports`, follows intra-bridge symlinks and reports escaping
/// symlinks, and enforces bounded file/probe/byte budgets across fixed-point
/// waves.
#[allow(clippy::too_many_arguments)]
fn scan_intra_member_skipped_dir_bridges(
    canonical_root: &Path,
    src_idx: usize,
    src_rel_dir: &str,
    src_name: &str,
    live_free_base_names: &[String],
    src_member_path: &Path,
    initial_targets: &[BridgeSeed],
    base_scan: &MemberEdgeScan,
    regular_nested_norm_index: &HashMap<String, String>,
    member_by_dir_lookup: &HashMap<String, usize>,
    path_ci: bool,
    state: &mut BridgeScanState,
    nested_pkg_cache: &mut NestedPkgCache,
    dir_canon_cache: &mut DirCanonCache,
    path_canon_cache: &mut PathCanonCache,
) -> BridgeScanOutput {
    const MAX_BRIDGE_RUNTIME_FILES: usize = 10_000;
    const MAX_BRIDGE_DECL_FILES: usize = 10_000;
    const MAX_BRIDGE_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_BRIDGE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_BRIDGE_PROBES: usize = 250_000;
    const MAX_BRIDGE_ERRORS: usize = 64;

    let mut queue: VecDeque<BridgeSeed> = VecDeque::new();
    let mut scanned_out: Vec<(String, Vec<lpm_ast::edges::ModuleEdge>, bool)> = Vec::new();
    let mut manifest_escape_targets: Vec<(String, &'static str, String, String, bool)> = Vec::new();

    let record_error = |errors: &mut Vec<(String, String)>, rel: String, msg: String| {
        if errors.len() < MAX_BRIDGE_ERRORS {
            errors.push((rel, msg));
        }
    };

    let extract_skipped_member_sub = |ws_rel: &str| -> Option<String> {
        let member_sub = strip_member_subpath(ws_rel, src_rel_dir, path_ci)?;
        is_governance_skipped_member_subpath(member_sub, path_ci).then(|| member_sub.to_owned())
    };

    let try_enqueue_sub = |sub: String,
                           base_only: bool,
                           virtual_dirs: &[VirtualDirAnchor],
                           queued_subs: &mut HashMap<String, (bool, HashSet<VirtualDirAnchor>)>,
                           queue: &mut VecDeque<BridgeSeed>,
                           errors: &mut Vec<(String, String)>| {
        let mut overflowed = false;
        match queued_subs.get_mut(&sub) {
            None => {
                let mut seen_vdirs = HashSet::new();
                let mut kept_vdirs = Vec::new();
                for vd in virtual_dirs {
                    if seen_vdirs.contains(vd) {
                        continue;
                    }
                    if seen_vdirs.len() >= MAX_VIRTUAL_DIRS_PER_NODE {
                        overflowed = true;
                        break;
                    }
                    seen_vdirs.insert(vd.clone());
                    kept_vdirs.push(vd.clone());
                }
                queued_subs.insert(sub.clone(), (base_only, seen_vdirs));
                queue.push_back((sub.clone(), base_only, kept_vdirs));
            }
            Some((existing_base_only, existing_vdirs)) => {
                let upgraded = *existing_base_only && !base_only;
                if upgraded {
                    *existing_base_only = false;
                }
                let mut added_vdirs = Vec::new();
                for vd in virtual_dirs {
                    if existing_vdirs.contains(vd) {
                        continue;
                    }
                    if existing_vdirs.len() >= MAX_VIRTUAL_DIRS_PER_NODE {
                        overflowed = true;
                        break;
                    }
                    existing_vdirs.insert(vd.clone());
                    added_vdirs.push(vd.clone());
                }
                if upgraded {
                    let all_vdirs: Vec<VirtualDirAnchor> = existing_vdirs.iter().cloned().collect();
                    queue.push_back((sub.clone(), false, all_vdirs));
                } else if !added_vdirs.is_empty() {
                    queue.push_back((sub.clone(), *existing_base_only, added_vdirs));
                }
            }
        }
        if overflowed {
            record_error(
                errors,
                sub,
                format!(
                    "member `{src_rel_dir}` exceeded the {MAX_VIRTUAL_DIRS_PER_NODE}-anchor virtual directory cap for skipped-directory verification"
                ),
            );
        }
    };

    for (t, base_only, vdirs) in initial_targets {
        if let Some(sub) = extract_skipped_member_sub(t) {
            try_enqueue_sub(
                sub,
                *base_only,
                vdirs,
                &mut state.queued_subs,
                &mut queue,
                &mut state.errors,
            );
        }
    }

    let enqueue_ws_target = |ws_rel: &str,
                             source_ws: &str,
                             raw_spec: &str,
                             base_only: bool,
                             virtual_dirs: &[VirtualDirAnchor],
                             queued_subs: &mut HashMap<
        String,
        (bool, HashSet<VirtualDirAnchor>),
    >,
                             queue: &mut VecDeque<BridgeSeed>,
                             errors: &mut Vec<(String, String)>,
                             manifest_escape_targets: &mut Vec<(
        String,
        &'static str,
        String,
        String,
        bool,
    )>,
                             dir_canon_cache: &mut DirCanonCache,
                             path_canon_cache: &mut PathCanonCache| {
        if find_owning_member_by_dir_map(member_by_dir_lookup, ws_rel, path_ci) != Some(src_idx) {
            manifest_escape_targets.push((
                source_ws.to_owned(),
                "manifest",
                raw_spec.to_owned(),
                ws_rel.to_owned(),
                base_only,
            ));
        } else if let Some(next_sub) = extract_skipped_member_sub(ws_rel) {
            try_enqueue_sub(
                next_sub,
                base_only,
                virtual_dirs,
                queued_subs,
                queue,
                errors,
            );
        }
        for res in canonicalize_workspace_rel_cached(
            canonical_root,
            ws_rel,
            dir_canon_cache,
            path_canon_cache,
        ) {
            if let Ok(canon_rel) = res
                && canon_rel != ws_rel
            {
                if find_owning_member_by_dir_map(member_by_dir_lookup, &canon_rel, path_ci)
                    != Some(src_idx)
                {
                    manifest_escape_targets.push((
                        source_ws.to_owned(),
                        "symlink",
                        raw_spec.to_owned(),
                        canon_rel,
                        base_only,
                    ));
                } else if let Some(next_sub) = extract_skipped_member_sub(&canon_rel) {
                    let mut sym_vdirs = virtual_dirs.to_vec();
                    let sym_anchor = VirtualDirAnchor {
                        dir_ws: ws_rel.to_owned(),
                        pkg_root_remap: None,
                    };
                    if !sym_vdirs.contains(&sym_anchor) {
                        sym_vdirs.push(sym_anchor);
                    }
                    try_enqueue_sub(next_sub, base_only, &sym_vdirs, queued_subs, queue, errors);
                }
            }
        }
    };

    // Inspect ancestor directories of a scanned bridge file inside skipped dirs
    // once per directory so `dist/package.json` or `dist/Pkg/package.json`
    // `#imports` are always discovered before edge resolution.
    let inspect_skipped_ancestors =
        |member_file: &str,
         base_only: bool,
         state: &mut BridgeScanState,
         nested_pkg_cache: &mut NestedPkgCache,
         manifest_escape_targets: &mut Vec<(String, &'static str, String, String, bool)>| {
            let mut cursor = member_file.rsplit_once('/').map_or("", |(d, _)| d);
            while !cursor.is_empty() && is_governance_skipped_member_subpath(cursor, path_ci) {
                let norm_key = normalize_dir_key(cursor, path_ci);
                let should_check = match state.checked_pkg_dirs.get_mut(&norm_key) {
                    None => {
                        state.checked_pkg_dirs.insert(norm_key.clone(), base_only);
                        true
                    }
                    Some(prev_base_only) if *prev_base_only && !base_only => {
                        *prev_base_only = false;
                        true
                    }
                    Some(_) => false,
                };
                if should_check {
                    let dir_ws = join_workspace_rel(src_rel_dir, cursor);
                    if let Some(insp) = read_nested_package_json_entrypoints_cached(
                        canonical_root,
                        &src_member_path.join(cursor),
                        &dir_ws,
                        None,
                        nested_pkg_cache,
                    ) {
                        for (src_f, raw_s, esc_ws) in insp.escaped_manifest_targets {
                            if find_owning_member_by_dir_map(member_by_dir_lookup, &esc_ws, path_ci)
                                != Some(src_idx)
                            {
                                manifest_escape_targets
                                    .push((src_f, "symlink", raw_s, esc_ws, base_only));
                            }
                        }
                        if let Some(map) = insp.subpath_imports {
                            state.nested_imports.insert(norm_key, map);
                        } else if let Some(err_msg) = insp.error {
                            state.nested_import_errors.insert(norm_key, err_msg);
                        }
                    }
                }
                cursor = cursor.rsplit_once('/').map_or("", |(d, _)| d);
            }
        };

    while let Some((member_sub, cur_base_only, cur_virtual_dirs)) = queue.pop_front() {
        let trimmed = member_sub.trim_end_matches('/');
        let nested_pkg_dir_ws = join_workspace_rel(src_rel_dir, trimmed);
        let nested_pkg_file_ws = join_workspace_rel(&nested_pkg_dir_ws, "package.json");

        // 1. Inspect nested `package.json` inside the skipped directory first so
        //    its `exports`/`main`/`module`/`source`/`types` targets are expanded
        //    through the BFS queue (getting full extension, `index.*`, nested
        //    manifest, virtual `node_modules`/symlink anchor, and symlink
        //    resolution) and fail closed on errors.
        if let Some(insp) = read_nested_package_json_entrypoints_cached(
            canonical_root,
            &src_member_path.join(trimmed),
            &nested_pkg_dir_ws,
            None,
            nested_pkg_cache,
        ) {
            let norm_key = normalize_dir_key(trimmed, path_ci);
            match state.checked_pkg_dirs.get_mut(&norm_key) {
                None => {
                    state
                        .checked_pkg_dirs
                        .insert(norm_key.clone(), cur_base_only);
                }
                Some(prev_base_only) if *prev_base_only && !cur_base_only => {
                    *prev_base_only = false;
                }
                Some(_) => {}
            }
            if let Some(map) = insp.subpath_imports {
                state.nested_imports.insert(norm_key, map);
            }
            for (src_f, raw_s, target_ws) in insp.escaped_manifest_targets {
                if find_owning_member_by_dir_map(member_by_dir_lookup, &target_ws, path_ci)
                    != Some(src_idx)
                {
                    manifest_escape_targets.push((
                        src_f,
                        "symlink",
                        raw_s,
                        target_ws,
                        cur_base_only,
                    ));
                }
            }
            if let Some(msg) = insp.error {
                record_error(&mut state.errors, format!("{trimmed}/package.json"), msg);
            }
            for (raw, target_ws) in insp.resolved_targets {
                let mut child_vdirs = Vec::new();
                for anchor in &cur_virtual_dirs {
                    if let Some(child_vdir) = resolve_manifest_entrypoint_to_workspace(
                        canonical_root,
                        &anchor.dir_ws,
                        &raw,
                    ) && child_vdir != target_ws
                    {
                        let child_anchor = VirtualDirAnchor {
                            dir_ws: child_vdir,
                            pkg_root_remap: anchor.pkg_root_remap.clone(),
                        };
                        if !child_vdirs.contains(&child_anchor) {
                            child_vdirs.push(child_anchor);
                        }
                    }
                }
                enqueue_ws_target(
                    &target_ws,
                    &nested_pkg_file_ws,
                    &raw,
                    cur_base_only,
                    &child_vdirs,
                    &mut state.queued_subs,
                    &mut queue,
                    &mut state.errors,
                    &mut manifest_escape_targets,
                    dir_canon_cache,
                    path_canon_cache,
                );
            }
            for anchor in &cur_virtual_dirs {
                for raw in &insp.raw_targets {
                    if let Some(virt_ws) = resolve_manifest_entrypoint_to_workspace(
                        canonical_root,
                        &anchor.dir_ws,
                        raw,
                    ) {
                        let remapped = remap_virtual_anchor_target(virt_ws, anchor, path_ci);
                        enqueue_ws_target(
                            &remapped,
                            &nested_pkg_file_ws,
                            raw,
                            cur_base_only,
                            &[],
                            &mut state.queued_subs,
                            &mut queue,
                            &mut state.errors,
                            &mut manifest_escape_targets,
                            dir_canon_cache,
                            path_canon_cache,
                        );
                    }
                }
            }
        }

        // 2. Runtime and declaration candidates: ALL existing files are scanned
        //    so a harmless `.d.ts` or decoy `.ts` never hides a `.js` bridge.
        //    Skip redundant `.ext` and `/index.*` probes when `member_sub` already
        //    carries a recognized module extension and exists as a regular file.
        let exact_is_recognized_regular_file = has_recognized_module_ext(&member_sub)
            && src_member_path
                .join(&member_sub)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());

        let mut candidates: Vec<String> = Vec::with_capacity(if exact_is_recognized_regular_file {
            6
        } else {
            32
        });
        candidates.push(member_sub.clone());
        for (js_ext, ts_exts) in [
            (".js", &[".ts", ".tsx", ".d.ts"][..]),
            (".mjs", &[".mts", ".d.mts", ".ts", ".d.ts"][..]),
            (".cjs", &[".cts", ".d.cts", ".ts", ".d.ts"][..]),
            (".jsx", &[".tsx"][..]),
        ] {
            if let Some(stem) = member_sub.strip_suffix(js_ext) {
                for ts_ext in ts_exts {
                    candidates.push(format!("{stem}{ts_ext}"));
                }
            }
        }
        if !exact_is_recognized_regular_file {
            for ext in [
                ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts",
                ".d.cts", ".json", ".node",
            ] {
                candidates.push(format!("{member_sub}{ext}"));
            }
            for idx in [
                "index.js",
                "index.mjs",
                "index.cjs",
                "index.jsx",
                "index.ts",
                "index.tsx",
                "index.mts",
                "index.cts",
                "index.d.ts",
                "index.json",
                "index.node",
            ] {
                candidates.push(format!("{trimmed}/{idx}"));
            }
        }

        let mut cap_hit = false;
        for cand in candidates {
            match state.scanned_files_seen.get_mut(&cand) {
                None => {
                    state.scanned_files_seen.insert(cand.clone(), cur_base_only);
                }
                Some(existing_base_only) if *existing_base_only && !cur_base_only => {
                    *existing_base_only = false;
                }
                Some(_) => continue,
            }
            state.total_probes += 1;
            if state.total_probes > MAX_BRIDGE_PROBES {
                record_error(
                    &mut state.errors,
                    cand,
                    format!(
                        "member `{src_rel_dir}` exceeded the {MAX_BRIDGE_PROBES}-probe skipped-directory bridge budget"
                    ),
                );
                cap_hit = true;
                break;
            }
            let full = src_member_path.join(&cand);
            let Ok(meta) = full.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Some(canon) = safe_canonicalize_confined(&full, canonical_root)
                    && let Ok(rel) = canon.strip_prefix(canonical_root)
                {
                    let canon_ws = to_posix_rel_path(rel);
                    let ws_cand = join_workspace_rel(src_rel_dir, &cand);
                    if find_owning_member_by_dir_map(member_by_dir_lookup, &canon_ws, path_ci)
                        != Some(src_idx)
                    {
                        let raw_link = std::fs::read_link(&full)
                            .map_or_else(|_| cand.clone(), |p| p.to_string_lossy().into_owned());
                        manifest_escape_targets.push((
                            ws_cand,
                            "symlink",
                            raw_link,
                            canon_ws,
                            cur_base_only,
                        ));
                    } else if let Some(next_sub) = extract_skipped_member_sub(&canon_ws) {
                        let mut sym_vdirs = Vec::new();
                        if canon_ws != ws_cand {
                            sym_vdirs.push(VirtualDirAnchor {
                                dir_ws: ws_cand,
                                pkg_root_remap: None,
                            });
                        }
                        try_enqueue_sub(
                            next_sub,
                            cur_base_only,
                            &sym_vdirs,
                            &mut state.queued_subs,
                            &mut queue,
                            &mut state.errors,
                        );
                    }
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Some(canon) = safe_canonicalize_confined(&full, canonical_root) else {
                continue;
            };
            if let Ok(rel) = canon.strip_prefix(canonical_root) {
                let canon_ws = to_posix_rel_path(rel);
                if find_owning_member_by_dir_map(member_by_dir_lookup, &canon_ws, path_ci)
                    != Some(src_idx)
                {
                    let ws_cand = join_workspace_rel(src_rel_dir, &cand);
                    manifest_escape_targets.push((
                        ws_cand,
                        "symlink",
                        cand.clone(),
                        canon_ws,
                        cur_base_only,
                    ));
                    continue;
                }
            }
            let is_decl = is_declaration_file_path(&cand);
            if is_decl {
                if state.decl_files_scanned >= MAX_BRIDGE_DECL_FILES {
                    record_error(
                        &mut state.errors,
                        cand,
                        format!(
                            "member `{src_rel_dir}` exceeded the {MAX_BRIDGE_DECL_FILES}-file skipped-directory declaration bridge cap"
                        ),
                    );
                    cap_hit = true;
                    break;
                }
            } else if state.runtime_files_scanned >= MAX_BRIDGE_RUNTIME_FILES {
                record_error(
                    &mut state.errors,
                    cand,
                    format!(
                        "member `{src_rel_dir}` exceeded the {MAX_BRIDGE_RUNTIME_FILES}-file skipped-directory bridge scan cap"
                    ),
                );
                cap_hit = true;
                break;
            }
            let file_bytes = meta.len();
            if state.total_bytes_scanned.saturating_add(file_bytes) > MAX_BRIDGE_TOTAL_BYTES {
                record_error(
                    &mut state.errors,
                    cand,
                    format!(
                        "member `{src_rel_dir}` exceeded the {MAX_BRIDGE_TOTAL_BYTES}-byte aggregate skipped-directory bridge budget"
                    ),
                );
                cap_hit = true;
                break;
            }
            match scan_single_file_edges_in_dir_with_max_bytes(
                src_member_path,
                &cand,
                MAX_BRIDGE_FILE_BYTES,
            ) {
                Ok(Some(file)) => {
                    if is_decl {
                        state.decl_files_scanned += 1;
                    } else {
                        state.runtime_files_scanned += 1;
                    }
                    state.total_bytes_scanned =
                        state.total_bytes_scanned.saturating_add(file_bytes);
                    inspect_skipped_ancestors(
                        &cand,
                        cur_base_only,
                        state,
                        nested_pkg_cache,
                        &mut manifest_escape_targets,
                    );
                    let ws_cand = join_workspace_rel(src_rel_dir, &cand);
                    for edge in &file.edges {
                        for target in resolve_edge_targets_with_nested_overlay(
                            src_rel_dir,
                            edge,
                            base_scan,
                            Some(canonical_root),
                            Some(&state.nested_imports),
                            Some(regular_nested_norm_index),
                            path_ci,
                        ) {
                            match target {
                                WorkspaceEdgeTarget::WorkspacePath {
                                    workspace_rel_path, ..
                                } => {
                                    if find_owning_member_by_dir_map(
                                        member_by_dir_lookup,
                                        &workspace_rel_path,
                                        path_ci,
                                    ) == Some(src_idx)
                                    {
                                        if let Some(next_sub) =
                                            extract_skipped_member_sub(&workspace_rel_path)
                                        {
                                            try_enqueue_sub(
                                                next_sub,
                                                cur_base_only,
                                                &[],
                                                &mut state.queued_subs,
                                                &mut queue,
                                                &mut state.errors,
                                            );
                                        }
                                        for res in canonicalize_workspace_rel_cached(
                                            canonical_root,
                                            &workspace_rel_path,
                                            dir_canon_cache,
                                            path_canon_cache,
                                        ) {
                                            if let Ok(canon_rel) = res
                                                && canon_rel != workspace_rel_path
                                            {
                                                if find_owning_member_by_dir_map(
                                                    member_by_dir_lookup,
                                                    &canon_rel,
                                                    path_ci,
                                                ) != Some(src_idx)
                                                {
                                                    manifest_escape_targets.push((
                                                        ws_cand.clone(),
                                                        "symlink",
                                                        edge.specifier.clone(),
                                                        canon_rel,
                                                        cur_base_only,
                                                    ));
                                                } else if let Some(next_sub) =
                                                    extract_skipped_member_sub(&canon_rel)
                                                {
                                                    let sym_vdirs = vec![VirtualDirAnchor {
                                                        dir_ws: workspace_rel_path.clone(),
                                                        pkg_root_remap: None,
                                                    }];
                                                    try_enqueue_sub(
                                                        next_sub,
                                                        cur_base_only,
                                                        &sym_vdirs,
                                                        &mut state.queued_subs,
                                                        &mut queue,
                                                        &mut state.errors,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                WorkspaceEdgeTarget::Package {
                                    package_name,
                                    subpath,
                                    ..
                                } if package_name == src_name
                                    || live_free_base_names
                                        .iter()
                                        .any(|bn| bn == &package_name) =>
                                {
                                    let next_base_only = cur_base_only || package_name != src_name;
                                    let self_root_vdirs = ancestor_virtual_node_modules_dirs(
                                        src_rel_dir,
                                        src_rel_dir,
                                        &package_name,
                                        None,
                                    );
                                    let (self_targets, truncated) =
                                        collect_self_ref_workspace_targets(
                                            canonical_root,
                                            src_rel_dir,
                                            subpath.as_deref(),
                                            base_scan,
                                            &self_root_vdirs,
                                            path_ci,
                                        );
                                    if truncated {
                                        record_error(
                                            &mut state.errors,
                                            cand.clone(),
                                            format!(
                                                "member `{src_rel_dir}` `package.json` `exports` exceeded traversal cap ({EXPORT_TARGETS_MAX_LEAVES} leaves)"
                                            ),
                                        );
                                    }
                                    for self_ws in self_targets {
                                        let target_vdirs = target_virtual_node_modules_dirs(
                                            src_rel_dir,
                                            src_rel_dir,
                                            &self_ws,
                                            &package_name,
                                            path_ci,
                                        );
                                        enqueue_ws_target(
                                            &self_ws,
                                            &ws_cand,
                                            &edge.specifier,
                                            next_base_only,
                                            &target_vdirs,
                                            &mut state.queued_subs,
                                            &mut queue,
                                            &mut state.errors,
                                            &mut manifest_escape_targets,
                                            dir_canon_cache,
                                            path_canon_cache,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    scanned_out.push((cand, file.edges, cur_base_only));
                }
                Ok(None) => {}
                Err(error) => {
                    record_error(
                        &mut state.errors,
                        cand.clone(),
                        format!(
                            "failed to scan skipped-directory bridge file `{}`: {error}",
                            join_workspace_rel(src_rel_dir, &cand)
                        ),
                    );
                }
            }
        }
        if cap_hit {
            break;
        }
    }

    BridgeScanOutput {
        files: scanned_out,
        manifest_escape_targets,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_boundaries(
    workspace: &lpm_workspace::Workspace,
    canonical_root: &Path,
    member_rel_dirs: &[String],
    member_names: &[String],
    evicted_base_members: &[BaseMemberRecord],
    renamed_base_names: &HashMap<String, Vec<String>>,
    moved_base_dirs: &HashMap<String, Vec<String>>,
    catalogs: &HashMap<String, HashMap<String, String>>,
    merged_rules: &[MergedBoundaryRule],
    warnings: &mut Vec<String>,
) -> Result<Vec<BoundaryViolation>, LpmError> {
    let path_ci = cfg!(any(target_os = "macos", target_os = "windows"));
    let compiled: Vec<CompiledBoundaryRule<'_>> = merged_rules
        .iter()
        .map(|rule| {
            Ok(CompiledBoundaryRule {
                from_raw: &rule.from_raw,
                deny_raw: &rule.deny_raw,
                policy_source: rule.policy_source,
                from_path_matcher: compile_glob_matcher(&rule.from_raw, path_ci)?,
                from_name_matcher: compile_glob_matcher(&rule.from_raw, false)?,
                deny_matcher: compile_glob_matcher(&rule.deny_raw, false)?,
                deny_path_matcher: compile_glob_matcher(&rule.deny_raw, path_ci)?,
            })
        })
        .collect::<Result<Vec<_>, LpmError>>()?;

    // Build combined scan list: all current workspace members PLUS any evicted
    // base member directories that still exist as real (non-symlink) directories
    // inside `canonical_root` (so excluding a member via `"!packages/core"`
    // cannot hide boundary violations under `--against`, and replacing a member
    // with an outward symlink never reads external files).
    struct TargetMemberView {
        path: PathBuf,
        rel_dir: String,
        name: String,
        base_names: Vec<String>,
        base_rel_dirs: Vec<String>,
        package: Option<lpm_workspace::PackageJson>,
        is_evicted_base: bool,
    }

    let mut all_views: Vec<TargetMemberView> =
        Vec::with_capacity(workspace.members.len() + evicted_base_members.len());
    for (idx, m) in workspace.members.iter().enumerate() {
        let base_names = renamed_base_names
            .get(&member_rel_dirs[idx])
            .cloned()
            .unwrap_or_default();
        let base_rel_dirs = moved_base_dirs
            .get(&member_rel_dirs[idx])
            .cloned()
            .unwrap_or_default();
        all_views.push(TargetMemberView {
            path: m.path.clone(),
            rel_dir: member_rel_dirs[idx].clone(),
            name: member_names[idx].clone(),
            base_names,
            base_rel_dirs,
            package: Some(m.package.clone()),
            is_evicted_base: false,
        });
    }
    for evicted in evicted_base_members {
        if let Some(safe_dir) = verified_no_symlink_subdir(canonical_root, &evicted.rel_dir) {
            let pkg_path = safe_dir.join("package.json");
            let pkg = pkg_path
                .symlink_metadata()
                .ok()
                .filter(|m| m.is_file() && !m.file_type().is_symlink())
                .and_then(|_| lpm_workspace::read_package_json(&pkg_path).ok());
            all_views.push(TargetMemberView {
                path: safe_dir,
                rel_dir: evicted.rel_dir.clone(),
                name: evicted.name.clone(),
                base_names: vec![evicted.name.clone()],
                base_rel_dirs: Vec::new(),
                package: pkg,
                is_evicted_base: true,
            });
        }
    }

    let all_rel_dirs: Vec<String> = all_views.iter().map(|v| v.rel_dir.clone()).collect();
    // Keep current head names separate from historical base names so newly
    // added head-only rules never match a relocated/stubbed member under a
    // historical name from the baseline commit.
    let mut members_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut members_by_base_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut member_by_dir_exact: HashMap<&str, usize> = HashMap::new();
    let mut member_by_dir_lookup: HashMap<String, usize> = HashMap::new();
    for (i, v) in all_views.iter().enumerate() {
        if !v.is_evicted_base {
            members_by_name.entry(v.name.as_str()).or_default().push(i);
        } else {
            members_by_base_name
                .entry(v.name.as_str())
                .or_default()
                .push(i);
        }
        for old_name in &v.base_names {
            if old_name != &v.name || v.is_evicted_base {
                let entry = members_by_base_name.entry(old_name.as_str()).or_default();
                if !entry.contains(&i) {
                    entry.push(i);
                }
            }
        }
        member_by_dir_exact.insert(v.rel_dir.as_str(), i);
        member_by_dir_lookup.insert(normalize_dir_key(&v.rel_dir, path_ci), i);
    }

    // Precompute rule -> denied member lookup (`O(M * R)` once instead of per edge).
    let mut rule_denies_member: Vec<Vec<bool>> = vec![vec![false; all_views.len()]; compiled.len()];
    let mut rules_by_member: Vec<Vec<usize>> = vec![Vec::new(); all_views.len()];
    let mut rule_matched_any_from: Vec<bool> = vec![false; compiled.len()];
    let mut governed_members: Vec<usize> = Vec::new();

    for (m_idx, view) in all_views.iter().enumerate() {
        for (r_idx, rule) in compiled.iter().enumerate() {
            let deny_matches = rule.matches_deny_member(&view.rel_dir, &view.name)
                || (rule.policy_source != "head"
                    && (view
                        .base_names
                        .iter()
                        .any(|bn| rule.matches_deny_member(&view.rel_dir, bn))
                        || view
                            .base_rel_dirs
                            .iter()
                            .any(|bd| rule.matches_deny_member(bd, &view.name))));
            if deny_matches {
                rule_denies_member[r_idx][m_idx] = true;
            }
            let from_matches = rule.matches_from_member(&view.rel_dir, &view.name)
                || (rule.policy_source != "head"
                    && (view
                        .base_names
                        .iter()
                        .any(|bn| rule.matches_from_member(&view.rel_dir, bn))
                        || view
                            .base_rel_dirs
                            .iter()
                            .any(|bd| rule.matches_from_member(bd, &view.name))));
            if (!view.is_evicted_base || rule.policy_source != "head") && from_matches {
                rules_by_member[m_idx].push(r_idx);
                rule_matched_any_from[r_idx] = true;
            }
        }
        if !rules_by_member[m_idx].is_empty() {
            governed_members.push(m_idx);
        }
    }

    for (r_idx, &matched) in rule_matched_any_from.iter().enumerate() {
        if !matched && compiled[r_idx].policy_source != "base" {
            warnings.push(format!(
                "boundary rule `from = \"{}\"` (deny `\"{}\"`) matched 0 workspace members",
                compiled[r_idx].from_raw, compiled[r_idx].deny_raw
            ));
        }
    }

    if governed_members.is_empty() {
        return Ok(Vec::new());
    }

    let nested_children: Vec<Vec<String>> = all_rel_dirs
        .iter()
        .enumerate()
        .map(|(i, rel)| {
            all_rel_dirs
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

    // Flat single-level parallel AST scan over governed members only.
    let scans: HashMap<usize, MemberEdgeScan> = if governed_members.len() >= 4 {
        run_in_scan_pool(|| {
            governed_members
                .par_iter()
                .map(|&m_idx| {
                    let opts = EdgeScanOptions {
                        workspace_root: Some(canonical_root),
                        member_rel_dir: &all_views[m_idx].rel_dir,
                        allow_parallel: true,
                        strict: true,
                        stop_at_nested_packages: false,
                        excluded_member_subdirs: &nested_children[m_idx],
                        collect_symlinks: true,
                    };
                    let scan = scan_member_edges_with_options(&all_views[m_idx].path, &opts)
                        .map_err(|error| {
                            LpmError::Io(std::io::Error::new(
                                error.kind(),
                                format!(
                                    "failed to scan source edges in {}: {error}",
                                    all_views[m_idx].path.display()
                                ),
                            ))
                        })?;
                    Ok((m_idx, scan))
                })
                .collect::<Result<HashMap<_, _>, LpmError>>()
        })?
    } else {
        let mut map = HashMap::with_capacity(governed_members.len());
        for &m_idx in &governed_members {
            let opts = EdgeScanOptions {
                workspace_root: Some(canonical_root),
                member_rel_dir: &all_views[m_idx].rel_dir,
                allow_parallel: true,
                strict: true,
                stop_at_nested_packages: false,
                excluded_member_subdirs: &nested_children[m_idx],
                collect_symlinks: true,
            };
            let scan =
                scan_member_edges_with_options(&all_views[m_idx].path, &opts).map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to scan source edges in {}: {error}",
                            all_views[m_idx].path.display()
                        ),
                    ))
                })?;
            map.insert(m_idx, scan);
        }
        map
    };

    let mut violations_set: BTreeSet<BoundaryViolation> = BTreeSet::new();
    let mut dir_canon_cache: DirCanonCache = HashMap::new();
    let mut path_canon_cache: PathCanonCache = HashMap::new();

    for &src_idx in &governed_members {
        let src_view = &all_views[src_idx];
        let src_rel_dir = &src_view.rel_dir;
        let src_name = &src_view.name;
        let manifest_file = join_workspace_rel(src_rel_dir, "package.json");

        let record_bridge_scan_err =
            |violations_set: &mut BTreeSet<BoundaryViolation>, ws_file: String, err_msg: String| {
                if let Some(&first_r_idx) = rules_by_member[src_idx].first() {
                    let rule = &compiled[first_r_idx];
                    violations_set.insert(BoundaryViolation {
                        severity: GovernanceSeverity::Error,
                        policy_source: rule.policy_source,
                        rule_from: rule.from_raw.to_owned(),
                        matched_deny: rule.deny_raw.to_owned(),
                        from_member: src_name.clone(),
                        from_path: src_rel_dir.clone(),
                        source_file: ws_file.clone(),
                        line: None,
                        edge_class: "bridge_scan_error",
                        specifier: ws_file.clone(),
                        target: ws_file,
                        message: err_msg,
                    });
                }
            };

        let eval_ws_escape_target = |violations_set: &mut BTreeSet<BoundaryViolation>,
                                     ws_source_file: &str,
                                     line: Option<usize>,
                                     edge_class: &'static str,
                                     specifier: &str,
                                     target_ws: &str,
                                     base_only_rules: bool| {
            let dst_idx = find_owning_member_by_dir_map(&member_by_dir_lookup, target_ws, path_ci);
            if dst_idx == Some(src_idx) {
                return;
            }
            for &r_idx in &rules_by_member[src_idx] {
                let rule = &compiled[r_idx];
                if base_only_rules && rule.policy_source == "head" {
                    continue;
                }
                let denied = match dst_idx {
                    Some(d_idx)
                        if rule_denies_member[r_idx][d_idx]
                            || rule.matches_workspace_path(target_ws)
                            || strip_member_subpath(
                                target_ws,
                                &all_views[d_idx].rel_dir,
                                path_ci,
                            )
                            .is_some_and(|sub| {
                                member_subpath_denied(
                                    rule,
                                    &all_views[d_idx].rel_dir,
                                    &all_views[d_idx].name,
                                    &all_views[d_idx].base_names,
                                    &all_views[d_idx].base_rel_dirs,
                                    sub,
                                )
                            }) =>
                    {
                        Some(format!("{} ({target_ws})", all_views[d_idx].name))
                    }
                    None if rule.matches_workspace_path(target_ws) => Some(target_ws.to_owned()),
                    _ => None,
                };
                if let Some(target_label) = denied {
                    violations_set.insert(BoundaryViolation {
                            severity: GovernanceSeverity::Error,
                            policy_source: rule.policy_source,
                            rule_from: rule.from_raw.to_owned(),
                            matched_deny: rule.deny_raw.to_owned(),
                            from_member: src_name.clone(),
                            from_path: src_rel_dir.clone(),
                            source_file: ws_source_file.to_owned(),
                            line,
                            edge_class,
                            specifier: specifier.to_owned(),
                            target: target_label.clone(),
                            message: format!(
                                "`{ws_source_file}` ({edge_class}) `{specifier}` -> `{target_label}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                                rule.from_raw, rule.deny_raw
                            ),
                        });
                }
            }
        };

        // Build per-member manifest dependency alias maps so AST bare imports of
        // aliased workspace deps (`"kit": "workspace:../ui"`), in-member local
        // deps (`"leak": "link:./build/leak"` / `"self": "link:."`), AND aliased
        // external deps (`"http-client": "npm:axios@^1.0.0"`) are all caught.
        let mut dep_aliases: HashMap<String, usize> = HashMap::new();
        let mut dep_aliases_base: HashMap<String, Vec<usize>> = HashMap::new();
        let mut in_member_local_deps: HashMap<String, Vec<String>> = HashMap::new();
        let mut external_dep_aliases: HashMap<String, String> = HashMap::new();

        // 1. Manifest edges.
        if let Some(ref pkg) = src_view.package {
            let all_manifest_deps = pkg
                .dependencies
                .iter()
                .chain(pkg.dev_dependencies.iter())
                .chain(pkg.optional_dependencies.iter())
                .chain(pkg.peer_dependencies.iter());
            for (dep_name, dep_spec) in all_manifest_deps {
                let resolved_member = resolve_manifest_dep_to_member(
                    &src_view.path,
                    canonical_root,
                    dep_name,
                    dep_spec,
                    &member_by_dir_exact,
                    &members_by_name,
                    catalogs,
                );
                if let Some(dst_idx) = resolved_member
                    && dst_idx != src_idx
                {
                    dep_aliases.insert(dep_name.clone(), dst_idx);
                }

                let expanded_spec = expand_catalog_spec(dep_name, dep_spec, catalogs);
                let aliased_pkg = expanded_spec
                    .strip_prefix("npm:")
                    .or_else(|| expanded_spec.strip_prefix("workspace:"))
                    .and_then(parse_aliased_pkg_name);
                let base_aliased_members: Vec<usize> = if resolved_member.is_none()
                    && let Some(target_pkg) = aliased_pkg
                    && let Some(list) = members_by_base_name.get(target_pkg)
                {
                    list.iter()
                        .copied()
                        .filter(|&d_idx| d_idx != src_idx)
                        .collect()
                } else {
                    Vec::new()
                };
                if !base_aliased_members.is_empty() {
                    let entry = dep_aliases_base.entry(dep_name.clone()).or_default();
                    for &d_idx in &base_aliased_members {
                        if !entry.contains(&d_idx) {
                            entry.push(d_idx);
                        }
                    }
                }
                if let Some(target_pkg) = aliased_pkg
                    && resolved_member.is_none()
                {
                    external_dep_aliases.insert(dep_name.clone(), target_pkg.to_owned());
                }

                let local_target_rel = expanded_spec
                    .strip_prefix("link:")
                    .or_else(|| expanded_spec.strip_prefix("file:"))
                    .or_else(|| expanded_spec.strip_prefix("portal:"))
                    .or_else(|| {
                        expanded_spec.strip_prefix("workspace:").and_then(|rest| {
                            (rest == "."
                                || rest == ".."
                                || rest.starts_with("./")
                                || rest.starts_with("../"))
                            .then_some(rest)
                        })
                    })
                    .and_then(|rel| {
                        if is_unc_or_device_path(rel) {
                            return None;
                        }
                        let is_win_drive = rel.len() >= 3
                            && rel.as_bytes()[0].is_ascii_alphabetic()
                            && rel.as_bytes()[1] == b':'
                            && matches!(rel.as_bytes()[2], b'/' | b'\\');
                        if rel.starts_with('/') || is_win_drive || Path::new(rel).is_absolute() {
                            let cand = Path::new(rel);
                            if cand.symlink_metadata().is_ok() {
                                let canon = safe_canonicalize_confined(cand, canonical_root)?;
                                return canon
                                    .starts_with(canonical_root)
                                    .then(|| relative_posix_path(canonical_root, &canon));
                            }
                            return resolve_absolute_path_in_workspace(rel, canonical_root);
                        }
                        let joined = src_view.path.join(rel);
                        if joined.symlink_metadata().is_ok() {
                            let canon = safe_canonicalize_confined(&joined, canonical_root)?;
                            return canon
                                .starts_with(canonical_root)
                                .then(|| relative_posix_path(canonical_root, &canon));
                        }
                        resolve_member_relative_to_workspace(src_rel_dir, rel)
                    });

                if let Some(ref rel) = local_target_rel
                    && find_owning_member_by_dir_map(&member_by_dir_lookup, rel, path_ci)
                        == Some(src_idx)
                {
                    let list = in_member_local_deps.entry(dep_name.clone()).or_default();
                    if !list.contains(rel) {
                        list.push(rel.clone());
                    }
                }

                let candidate_dst_head: Vec<usize> = if let Some(d_idx) = resolved_member {
                    vec![d_idx]
                } else if let Some(list) = members_by_name.get(dep_name.as_str()) {
                    list.iter()
                        .copied()
                        .filter(|&d_idx| {
                            manifest_spec_resolves_to_local_member(
                                expanded_spec,
                                all_views[d_idx]
                                    .package
                                    .as_ref()
                                    .and_then(|p| p.version.as_deref()),
                            )
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let mut candidate_dst_base_extra: Vec<usize> = if resolved_member.is_some() {
                    Vec::new()
                } else if let Some(list) = members_by_base_name.get(dep_name.as_str()) {
                    list.iter()
                        .copied()
                        .filter(|&d_idx| {
                            !candidate_dst_head.contains(&d_idx)
                                && manifest_spec_resolves_to_local_member(
                                    expanded_spec,
                                    all_views[d_idx]
                                        .package
                                        .as_ref()
                                        .and_then(|p| p.version.as_deref()),
                                )
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                for &d_idx in &base_aliased_members {
                    if !candidate_dst_head.contains(&d_idx)
                        && !candidate_dst_base_extra.contains(&d_idx)
                    {
                        candidate_dst_base_extra.push(d_idx);
                    }
                }

                let safe_spec = redact_specifier_credentials(dep_spec);

                for &r_idx in &rules_by_member[src_idx] {
                    let rule = &compiled[r_idx];
                    let mut denied_targets: BTreeSet<String> = BTreeSet::new();
                    let extra_base = if rule.policy_source != "head" {
                        candidate_dst_base_extra.as_slice()
                    } else {
                        &[]
                    };
                    let any_dst_candidates =
                        !candidate_dst_head.is_empty() || !extra_base.is_empty();
                    for &d_idx in candidate_dst_head.iter().chain(extra_base.iter()) {
                        if d_idx != src_idx && rule_denies_member[r_idx][d_idx] {
                            denied_targets.insert(format!(
                                "{} ({})",
                                all_views[d_idx].name, all_views[d_idx].rel_dir
                            ));
                        }
                    }
                    // Also test the concrete target subdirectory path (e.g.
                    // `file:../../apps/b/private` against `deny = ["apps/b/private"]`,
                    // `"@acme/b/private"`, or moved `base_rel_dirs` subpath rules).
                    if let Some(ref rel) = local_target_rel
                        && rel != src_rel_dir
                    {
                        if rule.matches_workspace_path(rel) {
                            denied_targets.insert(rel.clone());
                        } else if let Some(d_idx) =
                            find_owning_member_by_dir_map(&member_by_dir_lookup, rel, path_ci)
                            && d_idx != src_idx
                            && let Some(sub) =
                                strip_member_subpath(rel, &all_views[d_idx].rel_dir, path_ci)
                            && member_subpath_denied(
                                rule,
                                &all_views[d_idx].rel_dir,
                                &all_views[d_idx].name,
                                &all_views[d_idx].base_names,
                                &all_views[d_idx].base_rel_dirs,
                                sub,
                            )
                        {
                            denied_targets.insert(format!("{} ({rel})", all_views[d_idx].name));
                        }
                    }
                    if !any_dst_candidates && local_target_rel.is_none() {
                        if rule.deny_matcher.is_match(dep_name.as_str()) {
                            denied_targets.insert(dep_name.clone());
                        }
                        if let Some(target_pkg) = aliased_pkg
                            && rule.deny_matcher.is_match(target_pkg)
                        {
                            denied_targets.insert(target_pkg.to_owned());
                        }
                    }

                    for target in denied_targets {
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
                            specifier: format!("{dep_name}@{safe_spec}"),
                            target: target.clone(),
                            message: format!(
                                "`{src_name}` ({src_rel_dir}) declares `{dep_name}` ({safe_spec}) -> `{target}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                                rule.from_raw, rule.deny_raw
                            ),
                        });
                    }
                }
            }
        }

        let Some(scan) = scans.get(&src_idx) else {
            continue;
        };

        // 1b. Member's own `package.json` entrypoints (`main`/`module`/`exports`/...)
        //     must not escape into denied workspace members directly or via symlinks.
        {
            let mut own_entrypoints: Vec<String> = scan.package_entrypoints.clone();
            if let Some(ref exp) = scan.package_exports {
                let mut export_targets: Vec<String> = Vec::new();
                if collect_all_export_targets(exp, &mut export_targets) {
                    record_bridge_scan_err(
                        &mut violations_set,
                        manifest_file.clone(),
                        format!(
                            "member `{src_rel_dir}` `package.json` `exports` exceeded traversal cap ({WHOLE_MANIFEST_EXPORT_MAX_LEAVES} leaves)"
                        ),
                    );
                }
                for target in export_targets {
                    if !own_entrypoints.contains(&target) {
                        own_entrypoints.push(target);
                    }
                }
            }
            let mut parent_dir_exists_cache: HashMap<String, bool> = HashMap::new();
            for raw_ep in own_entrypoints {
                if let Some(ws_target) =
                    resolve_manifest_entrypoint_to_workspace(canonical_root, src_rel_dir, &raw_ep)
                {
                    let owner =
                        find_owning_member_by_dir_map(&member_by_dir_lookup, &ws_target, path_ci);
                    if owner != Some(src_idx) {
                        eval_ws_escape_target(
                            &mut violations_set,
                            &manifest_file,
                            None,
                            "manifest",
                            &raw_ep,
                            &ws_target,
                            false,
                        );
                    }
                    // Fast path: skip ~24 leaf `lstat` probes for intra-member
                    // unbuilt entrypoints (e.g. `./dist/...` before `tsc` runs)
                    // when the member has zero symlinks, the target's parent
                    // directory does not exist, AND no existing ancestor inside
                    // the member is a symlink (so `build/link/missing/index.js`
                    // with `build/link -> ../../../apps/web` is never skipped).
                    let parent_ws = ws_target.rsplit_once('/').map_or("", |(p, _)| p);
                    let parent_exists_or_symlink = *parent_dir_exists_cache
                        .entry(parent_ws.to_owned())
                        .or_insert_with(|| {
                            if parent_ws.is_empty() || parent_ws == src_rel_dir {
                                return true;
                            }
                            if canonical_root.join(parent_ws).symlink_metadata().is_ok() {
                                return true;
                            }
                            let mut anc = parent_ws;
                            while let Some((p, _)) = anc.rsplit_once('/') {
                                if p == src_rel_dir || p.is_empty() {
                                    break;
                                }
                                if let Ok(meta) = canonical_root.join(p).symlink_metadata()
                                    && meta.file_type().is_symlink()
                                {
                                    return true;
                                }
                                anc = p;
                            }
                            false
                        });
                    if owner != Some(src_idx)
                        || !scan.symlinks.is_empty()
                        || parent_exists_or_symlink
                    {
                        for res in canonicalize_workspace_rel_cached(
                            canonical_root,
                            &ws_target,
                            &mut dir_canon_cache,
                            &mut path_canon_cache,
                        ) {
                            if let Ok(canon_rel) = res
                                && canon_rel != ws_target
                            {
                                eval_ws_escape_target(
                                    &mut violations_set,
                                    &manifest_file,
                                    None,
                                    "symlink",
                                    &raw_ep,
                                    &canon_rel,
                                    false,
                                );
                            }
                        }
                    }
                }
            }
        }

        // 2. Symlink boundary checks inside governed member.
        for sym in &scan.symlinks {
            let ws_sym_file = join_workspace_rel(src_rel_dir, &sym.relative_path);
            let Some(ref canon_target) = sym.canonical_target else {
                continue;
            };
            let Ok(rel_target) = canon_target.strip_prefix(canonical_root) else {
                continue;
            };
            let target_posix = to_posix_rel_path(rel_target);
            let dst_idx =
                find_owning_member_by_dir_map(&member_by_dir_lookup, &target_posix, path_ci);
            if dst_idx == Some(src_idx) {
                continue;
            }
            for &r_idx in &rules_by_member[src_idx] {
                let rule = &compiled[r_idx];
                let denied = match dst_idx {
                    Some(d_idx)
                        if rule_denies_member[r_idx][d_idx]
                            || strip_member_subpath(
                                &target_posix,
                                &all_views[d_idx].rel_dir,
                                path_ci,
                            )
                            .is_some_and(|sub| {
                                member_subpath_denied(
                                    rule,
                                    &all_views[d_idx].rel_dir,
                                    &all_views[d_idx].name,
                                    &all_views[d_idx].base_names,
                                    &all_views[d_idx].base_rel_dirs,
                                    sub,
                                )
                            }) =>
                    {
                        Some(format!("{} ({target_posix})", all_views[d_idx].name))
                    }
                    _ if rule.matches_workspace_path(&target_posix) => Some(target_posix.clone()),
                    _ => None,
                };
                if let Some(target_label) = denied {
                    violations_set.insert(BoundaryViolation {
                        severity: GovernanceSeverity::Error,
                        policy_source: rule.policy_source,
                        rule_from: rule.from_raw.to_owned(),
                        matched_deny: rule.deny_raw.to_owned(),
                        from_member: src_name.clone(),
                        from_path: src_rel_dir.clone(),
                        source_file: ws_sym_file.clone(),
                        line: None,
                        edge_class: "symlink",
                        specifier: sym.raw_target.clone(),
                        target: target_label.clone(),
                        message: format!(
                            "`{ws_sym_file}` (symlink -> `{}`) resolves to `{target_label}`, violating boundary `from = \"{}\"` deny `\"{}\"`",
                            sym.raw_target, rule.from_raw, rule.deny_raw
                        ),
                    });
                }
            }
        }

        // 3. AST 4-edge collector (bare, relative ../../, #imports, tsconfig paths/baseUrl,
        //    re-exports, symlink-resolved paths, nested package.json entrypoints, and
        //    fixed-point on-demand bridge scanning under build/dist).
        let src_has_base_rule = rules_by_member[src_idx]
            .iter()
            .any(|&r_idx| compiled[r_idx].policy_source != "head");
        let live_free_base_names: Vec<String> = if src_has_base_rule {
            src_view
                .base_names
                .iter()
                .filter(|bn| {
                    !members_by_name.contains_key(bn.as_str())
                        && !dep_aliases.contains_key(bn.as_str())
                        && !external_dep_aliases.contains_key(bn.as_str())
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let nested_imports_by_norm: HashMap<String, String> = scan
            .nested_subpath_imports
            .keys()
            .map(|k| (normalize_dir_key(k, path_ci), k.clone()))
            .collect();
        let nested_errors_by_norm: HashMap<String, String> = scan
            .nested_package_errors
            .keys()
            .map(|k| (normalize_dir_key(k, path_ci), k.clone()))
            .collect();
        let mut nested_pkg_cache: NestedPkgCache = HashMap::new();
        let mut skipped_dir_bridge_seeds: Vec<BridgeSeed> = Vec::new();
        let mut inspected_regular_pkg_dirs: HashMap<String, (bool, HashSet<VirtualDirAnchor>)> =
            HashMap::new();
        let mut evaluate_file_edges =
            |ws_source_file: &str,
             edges: &[lpm_ast::edges::ModuleEdge],
             extra_nested_imports: Option<&NestedSubpathImportsOverlay>,
             extra_nested_errors: &HashMap<String, String>,
             file_base_only_rules: bool,
             collect_bridges: &mut Option<&mut Vec<BridgeSeed>>,
             nested_pkg_cache: &mut NestedPkgCache,
             dir_canon_cache: &mut DirCanonCache,
             path_canon_cache: &mut PathCanonCache| {
                let eval_self_or_local_targets =
                    |targets_ws: Vec<String>,
                     virtual_dirs_ws: &[VirtualDirAnchor],
                     spec_label: &str,
                     line: Option<usize>,
                     target_base_only: bool,
                     collect_bridges: &mut Option<&mut Vec<BridgeSeed>>,
                     dir_canon_cache: &mut DirCanonCache,
                     path_canon_cache: &mut PathCanonCache,
                     violations_set: &mut BTreeSet<BoundaryViolation>| {
                        for t_ws in targets_ws {
                            eval_ws_escape_target(
                                violations_set,
                                ws_source_file,
                                line,
                                "manifest",
                                spec_label,
                                &t_ws,
                                target_base_only,
                            );
                            if find_owning_member_by_dir_map(&member_by_dir_lookup, &t_ws, path_ci)
                                == Some(src_idx)
                                && let Some(bridges) = collect_bridges.as_deref_mut()
                            {
                                bridges.push((
                                    t_ws.clone(),
                                    target_base_only,
                                    virtual_dirs_ws.to_vec(),
                                ));
                            }
                            for res in canonicalize_workspace_rel_cached(
                                canonical_root,
                                &t_ws,
                                dir_canon_cache,
                                path_canon_cache,
                            ) {
                                if let Ok(canon_rel) = res
                                    && canon_rel != t_ws
                                {
                                    eval_ws_escape_target(
                                        violations_set,
                                        ws_source_file,
                                        line,
                                        "symlink",
                                        spec_label,
                                        &canon_rel,
                                        target_base_only,
                                    );
                                    if find_owning_member_by_dir_map(
                                        &member_by_dir_lookup,
                                        &canon_rel,
                                        path_ci,
                                    ) == Some(src_idx)
                                        && let Some(bridges) = collect_bridges.as_deref_mut()
                                    {
                                        let mut sym_vdirs = virtual_dirs_ws.to_vec();
                                        let sym_anchor = VirtualDirAnchor {
                                            dir_ws: t_ws.clone(),
                                            pkg_root_remap: None,
                                        };
                                        if !sym_vdirs.contains(&sym_anchor) {
                                            sym_vdirs.push(sym_anchor);
                                        }
                                        bridges.push((canon_rel, target_base_only, sym_vdirs));
                                    }
                                }
                            }
                        }
                    };

                // Expand chained regular-directory nested `package.json` entrypoints
                // inside `src_idx` with true BFS depth tracking (max depth 8, max
                // 512 directories per expansion), following intra-member directory
                // symlinks and virtual `node_modules/<link>` / symlink base
                // directories across all ancestors so symlinked subpaths, chained
                // manifests, and `link:`/`self` paths resolve identically to Node.
                let mut expand_regular_nested_pkg_dir =
                    |start_norm_sub: String,
                     start_actual_sub: String,
                     start_virtual_dirs_ws: &[VirtualDirAnchor],
                     spec_label: &str,
                     line: usize,
                     target_base_only: bool,
                     collect_bridges: &mut Option<&mut Vec<BridgeSeed>>,
                     nested_pkg_cache: &mut NestedPkgCache,
                     dir_canon_cache: &mut DirCanonCache,
                     path_canon_cache: &mut PathCanonCache,
                     violations_set: &mut BTreeSet<BoundaryViolation>| {
                        let mut start_overflow = false;
                        let seed_vdirs: Vec<VirtualDirAnchor> = match inspected_regular_pkg_dirs
                            .get_mut(&start_norm_sub)
                        {
                            None => {
                                let mut seen = HashSet::new();
                                let mut kept = Vec::new();
                                for vd in start_virtual_dirs_ws {
                                    if seen.contains(vd) {
                                        continue;
                                    }
                                    if seen.len() >= MAX_VIRTUAL_DIRS_PER_NODE {
                                        start_overflow = true;
                                        break;
                                    }
                                    seen.insert(vd.clone());
                                    kept.push(vd.clone());
                                }
                                inspected_regular_pkg_dirs
                                    .insert(start_norm_sub.clone(), (target_base_only, seen));
                                kept
                            }
                            Some((prev_base_only, prev_vdirs)) => {
                                let upgraded = *prev_base_only && !target_base_only;
                                if upgraded {
                                    *prev_base_only = false;
                                }
                                let mut added = Vec::new();
                                for vd in start_virtual_dirs_ws {
                                    if prev_vdirs.contains(vd) {
                                        continue;
                                    }
                                    if prev_vdirs.len() >= MAX_VIRTUAL_DIRS_PER_NODE {
                                        start_overflow = true;
                                        break;
                                    }
                                    prev_vdirs.insert(vd.clone());
                                    added.push(vd.clone());
                                }
                                if upgraded {
                                    prev_vdirs.iter().cloned().collect()
                                } else if !added.is_empty() {
                                    added
                                } else {
                                    if start_overflow {
                                        let cur_dir_ws =
                                            join_workspace_rel(src_rel_dir, &start_actual_sub);
                                        record_bridge_scan_err(
                                            violations_set,
                                            join_workspace_rel(&cur_dir_ws, "package.json"),
                                            format!(
                                                "member `{src_rel_dir}` exceeded the {MAX_VIRTUAL_DIRS_PER_NODE}-anchor virtual directory cap at `{cur_dir_ws}/package.json`"
                                            ),
                                        );
                                    }
                                    return;
                                }
                            }
                        };
                        if start_overflow {
                            let cur_dir_ws = join_workspace_rel(src_rel_dir, &start_actual_sub);
                            record_bridge_scan_err(
                                violations_set,
                                join_workspace_rel(&cur_dir_ws, "package.json"),
                                format!(
                                    "member `{src_rel_dir}` exceeded the {MAX_VIRTUAL_DIRS_PER_NODE}-anchor virtual directory cap at `{cur_dir_ws}/package.json`"
                                ),
                            );
                        }
                        const MAX_NESTED_MANIFEST_DEPTH: usize = 8;
                        const MAX_NESTED_MANIFEST_DIRS: usize = 512;
                        let mut dir_queue: VecDeque<(String, Vec<VirtualDirAnchor>, usize)> =
                            VecDeque::new();
                        dir_queue.push_back((start_actual_sub, seed_vdirs, 1));
                        let mut dirs_visited = 0usize;
                        while let Some((cur_sub, cur_virtual_dirs_ws, depth)) =
                            dir_queue.pop_front()
                        {
                            if depth > MAX_NESTED_MANIFEST_DEPTH
                                || dirs_visited >= MAX_NESTED_MANIFEST_DIRS
                            {
                                let cur_dir_ws = join_workspace_rel(src_rel_dir, &cur_sub);
                                record_bridge_scan_err(
                                    violations_set,
                                    join_workspace_rel(&cur_dir_ws, "package.json"),
                                    format!(
                                        "nested manifest chain from `{ws_source_file}` exceeded {MAX_NESTED_MANIFEST_DEPTH}-hop verification cap at `{cur_dir_ws}/package.json`"
                                    ),
                                );
                                break;
                            }
                            dirs_visited += 1;
                            let cur_dir_ws = join_workspace_rel(src_rel_dir, &cur_sub);
                            if let Some(err_msg) = scan.nested_package_errors.get(&cur_sub) {
                                record_bridge_scan_err(
                                    violations_set,
                                    join_workspace_rel(&cur_dir_ws, "package.json"),
                                    format!(
                                        "nested manifest `{}/package.json` could not be verified: {err_msg}",
                                        cur_dir_ws
                                    ),
                                );
                                continue;
                            }
                            if let Some(insp) = read_nested_package_json_entrypoints_cached(
                                canonical_root,
                                &src_view.path.join(&cur_sub),
                                &cur_dir_ws,
                                None,
                                nested_pkg_cache,
                            ) {
                                for (src_f, raw_s, esc_ws) in insp.escaped_manifest_targets {
                                    eval_ws_escape_target(
                                        violations_set,
                                        &src_f,
                                        Some(line),
                                        "symlink",
                                        &raw_s,
                                        &esc_ws,
                                        target_base_only,
                                    );
                                }
                                if let Some(msg) = insp.error {
                                    record_bridge_scan_err(
                                        violations_set,
                                        join_workspace_rel(&cur_dir_ws, "package.json"),
                                        msg,
                                    );
                                }
                                let mut next_targets: Vec<(String, Vec<VirtualDirAnchor>)> =
                                    Vec::new();
                                for (raw, t_ws) in insp.resolved_targets {
                                    let mut child_vdirs = Vec::new();
                                    for anchor in &cur_virtual_dirs_ws {
                                        if let Some(child_vdir) =
                                            resolve_manifest_entrypoint_to_workspace(
                                                canonical_root,
                                                &anchor.dir_ws,
                                                &raw,
                                            )
                                            && child_vdir != t_ws
                                        {
                                            let child_anchor = VirtualDirAnchor {
                                                dir_ws: child_vdir,
                                                pkg_root_remap: anchor.pkg_root_remap.clone(),
                                            };
                                            if !child_vdirs.contains(&child_anchor) {
                                                child_vdirs.push(child_anchor);
                                            }
                                        }
                                    }
                                    next_targets.push((t_ws, child_vdirs));
                                }
                                for anchor in &cur_virtual_dirs_ws {
                                    for raw in &insp.raw_targets {
                                        if let Some(virt_ws) =
                                            resolve_manifest_entrypoint_to_workspace(
                                                canonical_root,
                                                &anchor.dir_ws,
                                                raw,
                                            )
                                        {
                                            let remapped = remap_virtual_anchor_target(
                                                virt_ws, anchor, path_ci,
                                            );
                                            if !next_targets
                                                .iter()
                                                .any(|(existing, _)| existing == &remapped)
                                            {
                                                next_targets.push((remapped, Vec::new()));
                                            }
                                        }
                                    }
                                }
                                let mut maybe_queue_nested =
                                |cand_ws: &str,
                                 child_vdirs: &[VirtualDirAnchor],
                                 dir_queue: &mut VecDeque<(String, Vec<VirtualDirAnchor>, usize)>,
                                 violations_set: &mut BTreeSet<BoundaryViolation>| {
                                    if let Some(next_sub) =
                                        strip_member_subpath(cand_ws, src_rel_dir, path_ci)
                                    {
                                        let next_trimmed = next_sub.trim_end_matches('/');
                                        let next_norm = normalize_dir_key(next_trimmed, path_ci);
                                        if let Some(next_actual) = nested_imports_by_norm
                                            .get(&next_norm)
                                            .or_else(|| nested_errors_by_norm.get(&next_norm))
                                        {
                                            let mut overflowed = false;
                                            let queue_vdirs = match inspected_regular_pkg_dirs
                                                .get_mut(&next_norm)
                                            {
                                                None => {
                                                    let mut seen = HashSet::new();
                                                    let mut kept = Vec::new();
                                                    for vd in child_vdirs {
                                                        if seen.contains(vd) {
                                                            continue;
                                                        }
                                                        if seen.len() >= MAX_VIRTUAL_DIRS_PER_NODE {
                                                            overflowed = true;
                                                            break;
                                                        }
                                                        seen.insert(vd.clone());
                                                        kept.push(vd.clone());
                                                    }
                                                    inspected_regular_pkg_dirs.insert(
                                                        next_norm,
                                                        (target_base_only, seen),
                                                    );
                                                    Some(kept)
                                                }
                                                Some((prev_base_only, prev_vdirs)) => {
                                                    let upgraded =
                                                        *prev_base_only && !target_base_only;
                                                    if upgraded {
                                                        *prev_base_only = false;
                                                    }
                                                    let mut added = Vec::new();
                                                    for vd in child_vdirs {
                                                        if prev_vdirs.contains(vd) {
                                                            continue;
                                                        }
                                                        if prev_vdirs.len()
                                                            >= MAX_VIRTUAL_DIRS_PER_NODE
                                                        {
                                                            overflowed = true;
                                                            break;
                                                        }
                                                        prev_vdirs.insert(vd.clone());
                                                        added.push(vd.clone());
                                                    }
                                                    if upgraded {
                                                        Some(prev_vdirs.iter().cloned().collect())
                                                    } else if !added.is_empty() {
                                                        Some(added)
                                                    } else {
                                                        None
                                                    }
                                                }
                                            };
                                            if overflowed {
                                                let next_dir_ws =
                                                    join_workspace_rel(src_rel_dir, next_actual);
                                                record_bridge_scan_err(
                                                    violations_set,
                                                    join_workspace_rel(&next_dir_ws, "package.json"),
                                                    format!(
                                                        "member `{src_rel_dir}` exceeded the {MAX_VIRTUAL_DIRS_PER_NODE}-anchor virtual directory cap at `{next_dir_ws}/package.json`"
                                                    ),
                                                );
                                            }
                                            if let Some(vdirs_to_run) = queue_vdirs {
                                                dir_queue.push_back((
                                                    next_actual.clone(),
                                                    vdirs_to_run,
                                                    depth + 1,
                                                ));
                                            }
                                        }
                                    }
                                };
                                for (t_ws, child_vdirs) in &next_targets {
                                    maybe_queue_nested(
                                        t_ws,
                                        child_vdirs,
                                        &mut dir_queue,
                                        violations_set,
                                    );
                                    for res in canonicalize_workspace_rel_cached(
                                        canonical_root,
                                        t_ws,
                                        dir_canon_cache,
                                        path_canon_cache,
                                    ) {
                                        if let Ok(canon_rel) = res
                                            && canon_rel != *t_ws
                                        {
                                            let mut sym_vdirs = child_vdirs.clone();
                                            let sym_anchor = VirtualDirAnchor {
                                                dir_ws: t_ws.clone(),
                                                pkg_root_remap: None,
                                            };
                                            if !sym_vdirs.contains(&sym_anchor) {
                                                sym_vdirs.push(sym_anchor);
                                            }
                                            maybe_queue_nested(
                                                &canon_rel,
                                                &sym_vdirs,
                                                &mut dir_queue,
                                                violations_set,
                                            );
                                        }
                                    }
                                }
                                for (t_ws, child_vdirs) in next_targets {
                                    eval_self_or_local_targets(
                                        vec![t_ws],
                                        &child_vdirs,
                                        spec_label,
                                        Some(line),
                                        target_base_only,
                                        collect_bridges,
                                        dir_canon_cache,
                                        path_canon_cache,
                                        violations_set,
                                    );
                                }
                            }
                        }
                    };

                for edge in edges {
                    if edge.class == SpecifierClass::SubpathImport
                        && (!scan.nested_package_errors.is_empty()
                            || !extra_nested_errors.is_empty())
                    {
                        let mut dir_cursor =
                            edge.source_file.rsplit_once('/').map_or("", |(d, _)| d);
                        while !dir_cursor.is_empty() {
                            let norm_cur = normalize_dir_key(dir_cursor, path_ci);
                            // Stop at the nearest valid nested `package.json` scope
                            // (Node never walks past a valid nearer package boundary).
                            let has_valid_scope =
                                scan.nested_subpath_imports.contains_key(dir_cursor)
                                    || nested_imports_by_norm.contains_key(&norm_cur)
                                    || extra_nested_imports
                                        .is_some_and(|extra| extra.contains_key(&norm_cur));
                            if has_valid_scope {
                                break;
                            }
                            let regular_err =
                                scan.nested_package_errors.get(dir_cursor).or_else(|| {
                                    nested_errors_by_norm
                                        .get(&norm_cur)
                                        .and_then(|k| scan.nested_package_errors.get(k))
                                });
                            if let Some(err_msg) =
                                regular_err.or_else(|| extra_nested_errors.get(&norm_cur))
                            {
                                let nested_pkg_ws = join_workspace_rel(
                                    src_rel_dir,
                                    &format!("{dir_cursor}/package.json"),
                                );
                                record_bridge_scan_err(
                                    &mut violations_set,
                                    nested_pkg_ws,
                                    format!(
                                        "cannot resolve `#imports` specifier `{}` from `{ws_source_file}`: {err_msg}",
                                        edge.specifier
                                    ),
                                );
                                break;
                            }
                            dir_cursor = dir_cursor.rsplit_once('/').map_or("", |(d, _)| d);
                        }
                    }

                    let targets = resolve_edge_targets_with_nested_overlay(
                        src_rel_dir,
                        edge,
                        scan,
                        Some(canonical_root),
                        extra_nested_imports,
                        Some(&nested_imports_by_norm),
                        path_ci,
                    );
                    for target in targets {
                        match target {
                            WorkspaceEdgeTarget::Package {
                                package_name,
                                subpath,
                                via,
                            } => {
                                // In-member local dependency (`"leak": "link:./build/leak"`,
                                // `"lib": "link:./src/lib"`, `"self": "link:."`): resolve
                                // entrypoints, regular-dir nested manifests on subpaths,
                                // and bridge targets across ALL matching fields.
                                if let Some(local_bases) =
                                    in_member_local_deps.get(package_name.as_str())
                                {
                                    let mut local_targets: Vec<(String, String)> = Vec::new();
                                    let push_local_target =
                                        |list: &mut Vec<(String, String)>,
                                         t_ws: String,
                                         base_ws: &str| {
                                            if !list.iter().any(|(existing, existing_base)| {
                                                existing == &t_ws && existing_base == base_ws
                                            }) {
                                                list.push((t_ws, base_ws.to_owned()));
                                            }
                                        };
                                    for local_base_ws in local_bases {
                                        let virtual_link_root_dirs =
                                            ancestor_virtual_node_modules_dirs(
                                                src_rel_dir,
                                                local_base_ws,
                                                &package_name,
                                                None,
                                            );
                                        if local_base_ws == src_rel_dir {
                                            let (self_ws, truncated) =
                                                collect_self_ref_workspace_targets(
                                                    canonical_root,
                                                    src_rel_dir,
                                                    subpath.as_deref(),
                                                    scan,
                                                    &virtual_link_root_dirs,
                                                    path_ci,
                                                );
                                            if truncated {
                                                record_bridge_scan_err(
                                                    &mut violations_set,
                                                    manifest_file.clone(),
                                                    format!(
                                                        "member `{src_rel_dir}` `package.json` `exports` exceeded traversal cap ({EXPORT_TARGETS_MAX_LEAVES} leaves)"
                                                    ),
                                                );
                                            }
                                            for t_ws in self_ws {
                                                push_local_target(
                                                    &mut local_targets,
                                                    t_ws,
                                                    src_rel_dir,
                                                );
                                            }
                                        } else {
                                            let target_ws = match subpath.as_deref() {
                                                Some(sub) if !sub.is_empty() => {
                                                    join_workspace_rel(local_base_ws, sub)
                                                }
                                                _ => local_base_ws.clone(),
                                            };
                                            push_local_target(
                                                &mut local_targets,
                                                target_ws,
                                                local_base_ws,
                                            );
                                            if let Some(local_sub) = strip_member_subpath(
                                                local_base_ws,
                                                src_rel_dir,
                                                path_ci,
                                            ) && let Some(insp) =
                                                read_nested_package_json_entrypoints_cached(
                                                    canonical_root,
                                                    &src_view.path.join(local_sub),
                                                    local_base_ws,
                                                    subpath.as_deref(),
                                                    nested_pkg_cache,
                                                )
                                            {
                                                for (src_f, raw_s, esc_ws) in
                                                    insp.escaped_manifest_targets
                                                {
                                                    eval_ws_escape_target(
                                                        &mut violations_set,
                                                        &src_f,
                                                        Some(edge.line),
                                                        "symlink",
                                                        &raw_s,
                                                        &esc_ws,
                                                        file_base_only_rules,
                                                    );
                                                }
                                                if let Some(msg) = insp.error {
                                                    record_bridge_scan_err(
                                                        &mut violations_set,
                                                        join_workspace_rel(
                                                            local_base_ws,
                                                            "package.json",
                                                        ),
                                                        msg,
                                                    );
                                                }
                                                for (_, t_ws) in insp.resolved_targets {
                                                    push_local_target(
                                                        &mut local_targets,
                                                        t_ws,
                                                        local_base_ws,
                                                    );
                                                }
                                                for anchor in &virtual_link_root_dirs {
                                                    for raw in &insp.raw_targets {
                                                        if let Some(virt_ws) =
                                                            resolve_manifest_entrypoint_to_workspace(
                                                                canonical_root,
                                                                &anchor.dir_ws,
                                                                raw,
                                                            )
                                                        {
                                                            let remapped =
                                                                remap_virtual_anchor_target(
                                                                    virt_ws, anchor, path_ci,
                                                                );
                                                            push_local_target(
                                                                &mut local_targets,
                                                                remapped,
                                                                local_base_ws,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    // Expand regular-directory nested `package.json`
                                    // targets reached via local dependency subpaths,
                                    // anchoring each target at its actual subpath
                                    // inside `node_modules/<alias>/...` (and carrying
                                    // `base_ws` as the real package root).
                                    for (t_ws, base_ws) in local_targets {
                                        let target_vdirs = target_virtual_node_modules_dirs(
                                            src_rel_dir,
                                            &base_ws,
                                            &t_ws,
                                            &package_name,
                                            path_ci,
                                        );
                                        let mut cands: Vec<(String, Vec<VirtualDirAnchor>)> =
                                            vec![(t_ws.clone(), target_vdirs.clone())];
                                        for res in canonicalize_workspace_rel_cached(
                                            canonical_root,
                                            &t_ws,
                                            dir_canon_cache,
                                            path_canon_cache,
                                        ) {
                                            if let Ok(canon_rel) = res
                                                && canon_rel != t_ws
                                                && !cands.iter().any(|(c, _)| c == &canon_rel)
                                            {
                                                let mut sym_vdirs = target_vdirs.clone();
                                                let sym_anchor = VirtualDirAnchor {
                                                    dir_ws: t_ws.clone(),
                                                    pkg_root_remap: None,
                                                };
                                                if !sym_vdirs.contains(&sym_anchor) {
                                                    sym_vdirs.push(sym_anchor);
                                                }
                                                cands.push((canon_rel, sym_vdirs));
                                            }
                                        }
                                        for (cand_ws, cand_vdirs) in cands {
                                            if let Some(sub) =
                                                strip_member_subpath(&cand_ws, src_rel_dir, path_ci)
                                            {
                                                let trimmed_sub = sub.trim_end_matches('/');
                                                if !trimmed_sub.is_empty()
                                                    && !is_governance_skipped_member_subpath(
                                                        trimmed_sub,
                                                        path_ci,
                                                    )
                                                {
                                                    let norm_sub =
                                                        normalize_dir_key(trimmed_sub, path_ci);
                                                    if let Some(actual_sub) = nested_imports_by_norm
                                                        .get(&norm_sub)
                                                        .or_else(|| {
                                                            nested_errors_by_norm.get(&norm_sub)
                                                        })
                                                    {
                                                        expand_regular_nested_pkg_dir(
                                                            norm_sub,
                                                            actual_sub.clone(),
                                                            &cand_vdirs,
                                                            &edge.specifier,
                                                            edge.line,
                                                            file_base_only_rules,
                                                            collect_bridges,
                                                            nested_pkg_cache,
                                                            dir_canon_cache,
                                                            path_canon_cache,
                                                            &mut violations_set,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        eval_self_or_local_targets(
                                            vec![t_ws],
                                            &target_vdirs,
                                            &edge.specifier,
                                            Some(edge.line),
                                            file_base_only_rules,
                                            collect_bridges,
                                            dir_canon_cache,
                                            path_canon_cache,
                                            &mut violations_set,
                                        );
                                    }
                                }

                                let edge_class =
                                    classify_boundary_edge_label(edge.kind, via, false);
                                // Precedence: explicit local/workspace alias (`dep_aliases`)
                                // -> explicit external `npm:` alias (`external_dep_aliases`)
                                // -> matching workspace member by current name (+ historical
                                //    base name / historical workspace alias for base/both rules only).
                                let aliased_ext = external_dep_aliases.get(package_name.as_str());
                                let dst_candidates_head: Vec<usize> = if let Some(&aliased_idx) =
                                    dep_aliases.get(package_name.as_str())
                                {
                                    vec![aliased_idx]
                                } else if aliased_ext.is_some() {
                                    Vec::new()
                                } else if let Some(list) =
                                    members_by_name.get(package_name.as_str())
                                {
                                    list.clone()
                                } else {
                                    Vec::new()
                                };
                                let mut dst_candidates_base_extra: Vec<usize> = Vec::new();
                                if let Some(list) = dep_aliases_base.get(package_name.as_str()) {
                                    for &idx in list {
                                        if !dst_candidates_head.contains(&idx)
                                            && !dst_candidates_base_extra.contains(&idx)
                                        {
                                            dst_candidates_base_extra.push(idx);
                                        }
                                    }
                                } else if !dep_aliases.contains_key(package_name.as_str())
                                    && aliased_ext.is_none()
                                    && let Some(list) =
                                        members_by_base_name.get(package_name.as_str())
                                {
                                    for &idx in list {
                                        if !dst_candidates_head.contains(&idx)
                                            && !dst_candidates_base_extra.contains(&idx)
                                        {
                                            dst_candidates_base_extra.push(idx);
                                        }
                                    }
                                }

                                // Self-reference bare import (`@acme/core` or `@acme/core/leak`):
                                // evaluate escaping targets directly AND seed bridge scanner.
                                // Only consult historical base-name self-references when the
                                // member has a base/both rule AND no live member owns that name,
                                // and restrict historical-only self-references to base rules.
                                let is_live_self_ref = dst_candidates_head.contains(&src_idx);
                                let is_hist_only_self_ref = !is_live_self_ref
                                    && src_has_base_rule
                                    && dst_candidates_head.is_empty()
                                    && dst_candidates_base_extra.contains(&src_idx);
                                if is_live_self_ref || is_hist_only_self_ref {
                                    let self_root_vdirs = ancestor_virtual_node_modules_dirs(
                                        src_rel_dir,
                                        src_rel_dir,
                                        &package_name,
                                        None,
                                    );
                                    let (mut self_targets, truncated) =
                                        collect_self_ref_workspace_targets(
                                            canonical_root,
                                            src_rel_dir,
                                            subpath.as_deref(),
                                            scan,
                                            &self_root_vdirs,
                                            path_ci,
                                        );
                                    if truncated {
                                        record_bridge_scan_err(
                                            &mut violations_set,
                                            manifest_file.clone(),
                                            format!(
                                                "member `{src_rel_dir}` `package.json` `exports` exceeded traversal cap ({EXPORT_TARGETS_MAX_LEAVES} leaves)"
                                            ),
                                        );
                                    }
                                    if !has_active_package_exports(scan)
                                        && let Some(sub) = subpath.as_deref()
                                        && !sub.is_empty()
                                    {
                                        let direct_sub_ws = join_workspace_rel(src_rel_dir, sub);
                                        if !self_targets.contains(&direct_sub_ws) {
                                            self_targets.push(direct_sub_ws);
                                        }
                                    }
                                    let self_base_only =
                                        file_base_only_rules || is_hist_only_self_ref;
                                    for t_ws in self_targets {
                                        let target_vdirs = target_virtual_node_modules_dirs(
                                            src_rel_dir,
                                            src_rel_dir,
                                            &t_ws,
                                            &package_name,
                                            path_ci,
                                        );
                                        let mut cands: Vec<(String, Vec<VirtualDirAnchor>)> =
                                            vec![(t_ws.clone(), target_vdirs.clone())];
                                        for res in canonicalize_workspace_rel_cached(
                                            canonical_root,
                                            &t_ws,
                                            dir_canon_cache,
                                            path_canon_cache,
                                        ) {
                                            if let Ok(canon_rel) = res
                                                && canon_rel != t_ws
                                                && !cands.iter().any(|(c, _)| c == &canon_rel)
                                            {
                                                let mut sym_vdirs = target_vdirs.clone();
                                                let sym_anchor = VirtualDirAnchor {
                                                    dir_ws: t_ws.clone(),
                                                    pkg_root_remap: None,
                                                };
                                                if !sym_vdirs.contains(&sym_anchor) {
                                                    sym_vdirs.push(sym_anchor);
                                                }
                                                cands.push((canon_rel, sym_vdirs));
                                            }
                                        }
                                        for (cand_ws, cand_vdirs) in cands {
                                            if let Some(sub) =
                                                strip_member_subpath(&cand_ws, src_rel_dir, path_ci)
                                            {
                                                let trimmed_sub = sub.trim_end_matches('/');
                                                if !trimmed_sub.is_empty()
                                                    && !is_governance_skipped_member_subpath(
                                                        trimmed_sub,
                                                        path_ci,
                                                    )
                                                {
                                                    let norm_sub =
                                                        normalize_dir_key(trimmed_sub, path_ci);
                                                    if let Some(actual_sub) = nested_imports_by_norm
                                                        .get(&norm_sub)
                                                        .or_else(|| {
                                                            nested_errors_by_norm.get(&norm_sub)
                                                        })
                                                    {
                                                        expand_regular_nested_pkg_dir(
                                                            norm_sub,
                                                            actual_sub.clone(),
                                                            &cand_vdirs,
                                                            &edge.specifier,
                                                            edge.line,
                                                            self_base_only,
                                                            collect_bridges,
                                                            nested_pkg_cache,
                                                            dir_canon_cache,
                                                            path_canon_cache,
                                                            &mut violations_set,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        eval_self_or_local_targets(
                                            vec![t_ws],
                                            &target_vdirs,
                                            &edge.specifier,
                                            Some(edge.line),
                                            self_base_only,
                                            collect_bridges,
                                            dir_canon_cache,
                                            path_canon_cache,
                                            &mut violations_set,
                                        );
                                    }
                                }

                                let full_pkg_subpath = subpath
                                    .as_deref()
                                    .map(|sub| format!("{package_name}/{sub}"));
                                let full_ext_subpath = aliased_ext.and_then(|ext| {
                                    subpath.as_deref().map(|sub| format!("{ext}/{sub}"))
                                });
                                for &r_idx in &rules_by_member[src_idx] {
                                    let rule = &compiled[r_idx];
                                    if file_base_only_rules && rule.policy_source == "head" {
                                        continue;
                                    }
                                    let extra_base = if rule.policy_source != "head" {
                                        dst_candidates_base_extra.as_slice()
                                    } else {
                                        &[]
                                    };
                                    let any_dst =
                                        !dst_candidates_head.is_empty() || !extra_base.is_empty();
                                    let mut denied_labels: BTreeSet<String> = BTreeSet::new();
                                    if any_dst {
                                        for &d_idx in
                                            dst_candidates_head.iter().chain(extra_base.iter())
                                        {
                                            if d_idx == src_idx {
                                                continue;
                                            }
                                            let subpath_denied =
                                                subpath.as_deref().is_some_and(|sub| {
                                                    member_subpath_denied(
                                                        rule,
                                                        &all_views[d_idx].rel_dir,
                                                        &all_views[d_idx].name,
                                                        &all_views[d_idx].base_names,
                                                        &all_views[d_idx].base_rel_dirs,
                                                        sub,
                                                    )
                                                });
                                            if rule_denies_member[r_idx][d_idx] || subpath_denied {
                                                denied_labels.insert(format!(
                                                    "{} ({})",
                                                    all_views[d_idx].name, all_views[d_idx].rel_dir
                                                ));
                                            }
                                        }
                                    } else {
                                        if rule.deny_matcher.is_match(package_name.as_str()) {
                                            denied_labels.insert(package_name.clone());
                                        }
                                        if let Some(ref full_sub) = full_pkg_subpath
                                            && rule.deny_matcher.is_match(full_sub.as_str())
                                        {
                                            denied_labels.insert(full_sub.clone());
                                        }
                                        if let Some(ext) = aliased_ext
                                            && rule.deny_matcher.is_match(ext.as_str())
                                        {
                                            denied_labels.insert(ext.clone());
                                        }
                                        if let Some(ref full_ext) = full_ext_subpath
                                            && rule.deny_matcher.is_match(full_ext.as_str())
                                        {
                                            denied_labels.insert(full_ext.clone());
                                        }
                                    }
                                    for target_label in denied_labels {
                                        violations_set.insert(BoundaryViolation {
                                        severity: GovernanceSeverity::Error,
                                        policy_source: rule.policy_source,
                                        rule_from: rule.from_raw.to_owned(),
                                        matched_deny: rule.deny_raw.to_owned(),
                                        from_member: src_name.clone(),
                                        from_path: src_rel_dir.clone(),
                                        source_file: ws_source_file.to_owned(),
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
                                // Fast path: if the source member contains zero symlinks
                                // AND the lexical target is owned directly by `src_idx`
                                // (NOT a nested child member!) AND does not enter any
                                // skipped directory, skip filesystem canonicalization.
                                let lexical_owner = find_owning_member_by_dir_map(
                                    &member_by_dir_lookup,
                                    &workspace_rel_path,
                                    path_ci,
                                );
                                let intra_member = lexical_owner == Some(src_idx);
                                let enters_skipped_sub = intra_member
                                    && strip_member_subpath(
                                        &workspace_rel_path,
                                        src_rel_dir,
                                        path_ci,
                                    )
                                    .is_some_and(|sub| {
                                        is_governance_skipped_member_subpath(sub, path_ci)
                                    });
                                let needs_canon = !intra_member
                                    || !scan.symlinks.is_empty()
                                    || enters_skipped_sub;
                                let mut candidate_paths: Vec<String> =
                                    vec![workspace_rel_path.clone()];
                                let mut canon_left_member = false;
                                if needs_canon {
                                    for res in canonicalize_workspace_rel_cached(
                                        canonical_root,
                                        &workspace_rel_path,
                                        dir_canon_cache,
                                        path_canon_cache,
                                    ) {
                                        if let Ok(canon_rel) = res
                                            && canon_rel != workspace_rel_path
                                        {
                                            if find_owning_member_by_dir_map(
                                                &member_by_dir_lookup,
                                                &canon_rel,
                                                path_ci,
                                            ) != Some(src_idx)
                                            {
                                                canon_left_member = true;
                                            }
                                            if !candidate_paths.contains(&canon_rel) {
                                                candidate_paths.push(canon_rel);
                                            }
                                        }
                                    }
                                }

                                let edge_class = classify_boundary_edge_label(edge.kind, via, true);
                                for cand_path in &candidate_paths {
                                    let dst_idx = find_owning_member_by_dir_map(
                                        &member_by_dir_lookup,
                                        cand_path,
                                        path_ci,
                                    );
                                    let nm_pkg = extract_node_modules_package(cand_path, path_ci);
                                    if dst_idx == Some(src_idx) {
                                        // Directory import landing on the member's own root
                                        // (e.g. `require('..')` or case-variant `require('../../CORE')`):
                                        // expand the member's own entrypoints into bridge/escape checks.
                                        if normalize_dir_key(cand_path, path_ci)
                                            == normalize_dir_key(src_rel_dir, path_ci)
                                        {
                                            let (self_targets, truncated) =
                                                collect_self_ref_workspace_targets(
                                                    canonical_root,
                                                    src_rel_dir,
                                                    None,
                                                    scan,
                                                    &[],
                                                    path_ci,
                                                );
                                            if truncated {
                                                record_bridge_scan_err(
                                                    &mut violations_set,
                                                    manifest_file.clone(),
                                                    format!(
                                                        "member `{src_rel_dir}` `package.json` `exports` exceeded traversal cap ({EXPORT_TARGETS_MAX_LEAVES} leaves)"
                                                    ),
                                                );
                                            }
                                            for t_ws in &self_targets {
                                                let mut cands = vec![t_ws.clone()];
                                                for res in canonicalize_workspace_rel_cached(
                                                    canonical_root,
                                                    t_ws,
                                                    dir_canon_cache,
                                                    path_canon_cache,
                                                ) {
                                                    if let Ok(canon_rel) = res
                                                        && !cands.contains(&canon_rel)
                                                    {
                                                        cands.push(canon_rel);
                                                    }
                                                }
                                                for cand_ws in cands {
                                                    if let Some(sub) = strip_member_subpath(
                                                        &cand_ws,
                                                        src_rel_dir,
                                                        path_ci,
                                                    ) {
                                                        let trimmed_sub = sub.trim_end_matches('/');
                                                        if !trimmed_sub.is_empty()
                                                            && !is_governance_skipped_member_subpath(
                                                                trimmed_sub,
                                                                path_ci,
                                                            )
                                                        {
                                                            let norm_sub = normalize_dir_key(
                                                                trimmed_sub,
                                                                path_ci,
                                                            );
                                                            if let Some(actual_sub) =
                                                                nested_imports_by_norm
                                                                    .get(&norm_sub)
                                                                    .or_else(|| {
                                                                        nested_errors_by_norm
                                                                            .get(&norm_sub)
                                                                    })
                                                            {
                                                                expand_regular_nested_pkg_dir(
                                                                    norm_sub,
                                                                    actual_sub.clone(),
                                                                    &[],
                                                                    &edge.specifier,
                                                                    edge.line,
                                                                    file_base_only_rules,
                                                                    collect_bridges,
                                                                    nested_pkg_cache,
                                                                    dir_canon_cache,
                                                                    path_canon_cache,
                                                                    &mut violations_set,
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            eval_self_or_local_targets(
                                                self_targets,
                                                &[],
                                                &edge.specifier,
                                                Some(edge.line),
                                                file_base_only_rules,
                                                collect_bridges,
                                                dir_canon_cache,
                                                path_canon_cache,
                                                &mut violations_set,
                                            );
                                        } else if let Some(member_sub) =
                                            strip_member_subpath(cand_path, src_rel_dir, path_ci)
                                        {
                                            let trimmed_sub = member_sub.trim_end_matches('/');
                                            let norm_sub = normalize_dir_key(trimmed_sub, path_ci);
                                            let rel_vdirs: Vec<VirtualDirAnchor> =
                                                if cand_path != &workspace_rel_path {
                                                    vec![VirtualDirAnchor {
                                                        dir_ws: workspace_rel_path.clone(),
                                                        pkg_root_remap: None,
                                                    }]
                                                } else {
                                                    Vec::new()
                                                };
                                            if is_governance_skipped_member_subpath(
                                                trimmed_sub,
                                                path_ci,
                                            ) {
                                                // Do not enqueue symlinked third-party `node_modules`
                                                // paths whose canonical target left the member.
                                                if !(nm_pkg.is_some() && canon_left_member)
                                                    && let Some(bridges) =
                                                        collect_bridges.as_deref_mut()
                                                {
                                                    bridges.push((
                                                        cand_path.clone(),
                                                        file_base_only_rules,
                                                        rel_vdirs,
                                                    ));
                                                }
                                            } else if !trimmed_sub.is_empty()
                                                && let Some(actual_sub) =
                                                    nested_imports_by_norm.get(&norm_sub).or_else(
                                                        || nested_errors_by_norm.get(&norm_sub),
                                                    )
                                            {
                                                expand_regular_nested_pkg_dir(
                                                    norm_sub,
                                                    actual_sub.clone(),
                                                    &rel_vdirs,
                                                    &edge.specifier,
                                                    edge.line,
                                                    file_base_only_rules,
                                                    collect_bridges,
                                                    nested_pkg_cache,
                                                    dir_canon_cache,
                                                    path_canon_cache,
                                                    &mut violations_set,
                                                );
                                            }
                                        }
                                        if nm_pkg.is_none() {
                                            continue;
                                        }
                                    }
                                    for &r_idx in &rules_by_member[src_idx] {
                                        let rule = &compiled[r_idx];
                                        if file_base_only_rules && rule.policy_source == "head" {
                                            continue;
                                        }
                                        let mut denied_labels: BTreeSet<String> = BTreeSet::new();
                                        if let Some(d_idx) = dst_idx
                                            && d_idx != src_idx
                                            && (rule_denies_member[r_idx][d_idx]
                                                || rule.matches_workspace_path(cand_path)
                                                || strip_member_subpath(
                                                    cand_path,
                                                    &all_views[d_idx].rel_dir,
                                                    path_ci,
                                                )
                                                .is_some_and(|sub| {
                                                    member_subpath_denied(
                                                        rule,
                                                        &all_views[d_idx].rel_dir,
                                                        &all_views[d_idx].name,
                                                        &all_views[d_idx].base_names,
                                                        &all_views[d_idx].base_rel_dirs,
                                                        sub,
                                                    )
                                                }))
                                        {
                                            denied_labels.insert(format!(
                                                "{} ({cand_path})",
                                                all_views[d_idx].name
                                            ));
                                        } else if dst_idx.is_none()
                                            && rule.matches_workspace_path(cand_path)
                                        {
                                            denied_labels.insert(cand_path.clone());
                                        }
                                        if let Some((ref pkg_name, ref pkg_subpath)) = nm_pkg {
                                            let full_nm_sub = pkg_subpath
                                                .as_deref()
                                                .map(|sub| format!("{pkg_name}/{sub}"));
                                            let nm_head = members_by_name.get(pkg_name.as_str());
                                            let nm_base = if rule.policy_source != "head" {
                                                members_by_base_name.get(pkg_name.as_str())
                                            } else {
                                                None
                                            };
                                            if nm_head.is_some() || nm_base.is_some() {
                                                for &d_idx in nm_head
                                                    .into_iter()
                                                    .flatten()
                                                    .chain(nm_base.into_iter().flatten())
                                                {
                                                    if d_idx != src_idx {
                                                        let sub_match = pkg_subpath
                                                            .as_deref()
                                                            .is_some_and(|sub| {
                                                                member_subpath_denied(
                                                                    rule,
                                                                    &all_views[d_idx].rel_dir,
                                                                    &all_views[d_idx].name,
                                                                    &all_views[d_idx].base_names,
                                                                    &all_views[d_idx].base_rel_dirs,
                                                                    sub,
                                                                )
                                                            });
                                                        if rule_denies_member[r_idx][d_idx]
                                                            || sub_match
                                                        {
                                                            denied_labels.insert(format!(
                                                                "{} ({cand_path})",
                                                                all_views[d_idx].name
                                                            ));
                                                        }
                                                    }
                                                }
                                            } else {
                                                if rule.deny_matcher.is_match(pkg_name.as_str()) {
                                                    denied_labels.insert(pkg_name.clone());
                                                }
                                                if let Some(ref full_sub) = full_nm_sub {
                                                    if rule.deny_matcher.is_match(full_sub.as_str())
                                                    {
                                                        denied_labels.insert(full_sub.clone());
                                                    } else if let Some(stem) = [
                                                        ".ts", ".tsx", ".mts", ".cts", ".js",
                                                        ".jsx", ".mjs", ".cjs",
                                                    ]
                                                    .iter()
                                                    .find_map(|ext| full_sub.strip_suffix(ext))
                                                        && rule.deny_matcher.is_match(stem)
                                                    {
                                                        denied_labels.insert(stem.to_owned());
                                                    }
                                                }
                                            }
                                        }
                                        for target_label in denied_labels {
                                            violations_set.insert(BoundaryViolation {
                                            severity: GovernanceSeverity::Error,
                                            policy_source: rule.policy_source,
                                            rule_from: rule.from_raw.to_owned(),
                                            matched_deny: rule.deny_raw.to_owned(),
                                            from_member: src_name.clone(),
                                            from_path: src_rel_dir.clone(),
                                            source_file: ws_source_file.to_owned(),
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
                            }
                            WorkspaceEdgeTarget::EscapesWorkspace { .. } => {}
                        }
                    }
                }
            };

        let empty_nested_errors: HashMap<String, String> = HashMap::new();
        for file in &scan.files {
            let ws_source_file = join_workspace_rel(src_rel_dir, &file.relative_path);
            let mut seeds_ref = Some(&mut skipped_dir_bridge_seeds);
            evaluate_file_edges(
                &ws_source_file,
                &file.edges,
                None,
                &empty_nested_errors,
                false,
                &mut seeds_ref,
                &mut nested_pkg_cache,
                &mut dir_canon_cache,
                &mut path_canon_cache,
            );
        }

        if !skipped_dir_bridge_seeds.is_empty() {
            let mut bridge_state = BridgeScanState::default();
            let mut all_manifest_escape_targets: Vec<(String, &'static str, String, String, bool)> =
                Vec::new();
            // Fixed-point loop: evaluating scanned bridge files can discover new
            // bridge seeds via `in_member_local_deps` (`link:./build/nested`),
            // `require('..')`, or regular-dir `src/pkg/package.json`. Shared
            // `bridge_state` guarantees termination and enforces aggregate budgets
            // while overlaying discovered nested `#imports` without cloning `scan`.
            while !skipped_dir_bridge_seeds.is_empty() {
                let wave_seeds = std::mem::take(&mut skipped_dir_bridge_seeds);
                let bridge_output = scan_intra_member_skipped_dir_bridges(
                    canonical_root,
                    src_idx,
                    src_rel_dir,
                    src_name,
                    &live_free_base_names,
                    &src_view.path,
                    &wave_seeds,
                    scan,
                    &nested_imports_by_norm,
                    &member_by_dir_lookup,
                    path_ci,
                    &mut bridge_state,
                    &mut nested_pkg_cache,
                    &mut dir_canon_cache,
                    &mut path_canon_cache,
                );
                let extra_nested = (!bridge_state.nested_imports.is_empty())
                    .then_some(&bridge_state.nested_imports);
                for (bridge_rel, bridge_edges, bridge_base_only) in bridge_output.files {
                    let ws_bridge_file = join_workspace_rel(src_rel_dir, &bridge_rel);
                    let mut next_seeds_ref = Some(&mut skipped_dir_bridge_seeds);
                    evaluate_file_edges(
                        &ws_bridge_file,
                        &bridge_edges,
                        extra_nested,
                        &bridge_state.nested_import_errors,
                        bridge_base_only,
                        &mut next_seeds_ref,
                        &mut nested_pkg_cache,
                        &mut dir_canon_cache,
                        &mut path_canon_cache,
                    );
                }
                all_manifest_escape_targets.extend(bridge_output.manifest_escape_targets);
            }
            for (nested_pkg_file, escape_class, raw_spec, target_ws, base_only) in
                all_manifest_escape_targets
            {
                eval_ws_escape_target(
                    &mut violations_set,
                    &nested_pkg_file,
                    None,
                    escape_class,
                    &raw_spec,
                    &target_ws,
                    base_only,
                );
            }
            for (bridge_rel, err_msg) in bridge_state.errors {
                let ws_bridge_file = join_workspace_rel(src_rel_dir, &bridge_rel);
                record_bridge_scan_err(&mut violations_set, ws_bridge_file, err_msg);
            }
        }
    }

    Ok(violations_set.into_iter().collect())
}

fn strip_member_subpath<'a>(
    ws_rel_path: &'a str,
    member_rel_dir: &str,
    path_ci: bool,
) -> Option<&'a str> {
    if member_rel_dir == "." {
        return (!ws_rel_path.is_empty()).then_some(ws_rel_path);
    }
    if path_ci {
        if ws_rel_path.len() > member_rel_dir.len()
            && ws_rel_path.as_bytes()[member_rel_dir.len()] == b'/'
            && ws_rel_path[..member_rel_dir.len()].eq_ignore_ascii_case(member_rel_dir)
        {
            Some(&ws_rel_path[member_rel_dir.len() + 1..])
        } else {
            None
        }
    } else {
        ws_rel_path
            .strip_prefix(member_rel_dir)
            .and_then(|rest| rest.strip_prefix('/'))
    }
}

fn member_subpath_denied(
    rule: &CompiledBoundaryRule<'_>,
    rel_dir: &str,
    name: &str,
    base_names: &[String],
    base_rel_dirs: &[String],
    sub: &str,
) -> bool {
    let full = join_workspace_rel(rel_dir, sub);
    if rule.matches_workspace_path(&full) || rule.deny_matcher.is_match(format!("{name}/{sub}")) {
        return true;
    }
    if rule.policy_source != "head" {
        if base_names
            .iter()
            .any(|bn| rule.deny_matcher.is_match(format!("{bn}/{sub}")))
        {
            return true;
        }
        if base_rel_dirs
            .iter()
            .any(|bd| rule.matches_workspace_path(&join_workspace_rel(bd, sub)))
        {
            return true;
        }
    }
    false
}

fn extract_node_modules_package(ws_path: &str, path_ci: bool) -> Option<(String, Option<String>)> {
    let lower_storage;
    let search_in = if path_ci {
        lower_storage = ws_path.to_ascii_lowercase();
        lower_storage.as_str()
    } else {
        ws_path
    };
    let after_idx = if let Some(idx) = search_in.rfind("/node_modules/") {
        idx + "/node_modules/".len()
    } else if search_in.starts_with("node_modules/") {
        "node_modules/".len()
    } else {
        return None;
    };
    let after_nm = ws_path.get(after_idx..)?;
    let mut parts = after_nm.split('/');
    let first = parts.next()?;
    if first.is_empty() || first.starts_with('.') {
        return None;
    }
    let pkg_name = if first.starts_with('@') {
        let second = parts.next()?;
        if second.is_empty() {
            return None;
        }
        format!("{first}/{second}")
    } else {
        first.to_owned()
    };
    let rest: Vec<&str> = parts.filter(|s| !s.is_empty()).collect();
    let subpath = (!rest.is_empty()).then(|| rest.join("/"));
    Some((pkg_name, subpath))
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

// ─── Anti-Tampering `diff(P_base, P_head)` & Hardened Git Reader ───

fn expand_brace_glob_once(raw: &str) -> Vec<String> {
    let Some(open) = raw.find('{') else {
        return vec![raw.to_owned()];
    };
    let Some(rel_close) = raw[open + 1..].find('}') else {
        return vec![raw.to_owned()];
    };
    let close = open + 1 + rel_close;
    let body = &raw[open + 1..close];
    if body.contains('{') || !body.contains(',') {
        return vec![raw.to_owned()];
    }
    let prefix = &raw[..open];
    let suffix = &raw[close + 1..];
    body.split(',')
        .take(32)
        .map(|part| format!("{prefix}{part}{suffix}"))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn diff_governance_policies(
    base: &EffectiveGovernancePolicy,
    head: &EffectiveGovernancePolicy,
    base_members: &[BaseMemberRecord],
    head_rel_dirs: &[String],
    head_names: &[String],
    relocated_renamed: &HashMap<String, Vec<BaseMemberRecord>>,
    evicted_occupied_dirs: &HashSet<String>,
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

    // 3. Removed or altered `[[workspace.boundaries]]` rules.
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

    let path_ci = cfg!(any(target_os = "macos", target_os = "windows"));

    // 4. Governed workspace membership / move / rename tampering check:
    //    Even if `lpm.toml` is byte-identical, removing a governed member from
    //    `workspaces`, moving it via `git mv` out of a path glob, or renaming it
    //    so base boundary rules (including subpath denies) no longer match it
    //    must be flagged for human review.
    if !base_members.is_empty() && !base_pairs.is_empty() {
        let head_by_dir: HashMap<&str, &str> = head_rel_dirs
            .iter()
            .zip(head_names.iter())
            .map(|(d, n)| (d.as_str(), n.as_str()))
            .collect();
        let mut head_dirs_by_name: HashMap<&str, Vec<&str>> = HashMap::new();
        for (d, n) in head_rel_dirs.iter().zip(head_names.iter()) {
            head_dirs_by_name
                .entry(n.as_str())
                .or_default()
                .push(d.as_str());
        }
        let base_froms: BTreeSet<&str> = base_pairs.iter().map(|(f, _)| f.as_str()).collect();
        let base_denies: BTreeSet<&str> = base_pairs.iter().map(|(_, d)| d.as_str()).collect();
        let from_matchers: Vec<(&str, GlobMatcher, GlobMatcher)> = base_froms
            .into_iter()
            .map(|f| {
                Ok((
                    f,
                    compile_glob_matcher(f, path_ci)?,
                    compile_glob_matcher(f, false)?,
                ))
            })
            .collect::<Result<Vec<_>, LpmError>>()?;
        struct CompiledDenyMatcher<'a> {
            raw: &'a str,
            path_matcher: GlobMatcher,
            name_matcher: GlobMatcher,
            /// Compiled prefix globs at each `/` boundary (e.g. `packages/*` for
            /// `packages/*/internal/**` or `@acme/*` for `@acme/*/internal/*`)
            /// so wildcard subpath denies identify governed members accurately.
            prefix_path_matchers: Vec<GlobMatcher>,
            prefix_name_matchers: Vec<GlobMatcher>,
        }
        impl CompiledDenyMatcher<'_> {
            fn targets_member(&self, rel_dir: &str, name: &str, path_ci: bool) -> bool {
                if self.name_matcher.is_match(name)
                    || self.prefix_name_matchers.iter().any(|m| m.is_match(name))
                {
                    return true;
                }
                if self
                    .raw
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('/'))
                {
                    return true;
                }
                let literal_dir_subpath = if path_ci {
                    self.raw.len() > rel_dir.len()
                        && self.raw.as_bytes()[rel_dir.len()] == b'/'
                        && self.raw[..rel_dir.len()].eq_ignore_ascii_case(rel_dir)
                } else {
                    self.raw
                        .strip_prefix(rel_dir)
                        .is_some_and(|rest| rest.starts_with('/'))
                };
                if literal_dir_subpath {
                    return true;
                }
                // Test subpath prefixes ONLY against `rel_dir` itself (never
                // strict ancestors, so `deny = ["packages/core"]` does not match
                // sibling `packages/other` via ancestor `packages`), and walk
                // ancestor directories against the complete `path_matcher` only
                // (so `deny = ["apps"]` covers `apps/web`).
                if self
                    .prefix_path_matchers
                    .iter()
                    .any(|m| m.is_match(rel_dir))
                {
                    return true;
                }
                let mut cur = rel_dir;
                loop {
                    if self.path_matcher.is_match(cur) {
                        return true;
                    }
                    match cur.rsplit_once('/') {
                        Some((parent, _)) if !parent.is_empty() => cur = parent,
                        _ => break,
                    }
                }
                false
            }
        }

        let deny_matchers: Vec<CompiledDenyMatcher<'_>> = base_denies
            .into_iter()
            .map(|d| {
                let mut prefix_path_matchers = Vec::new();
                let mut prefix_name_matchers = Vec::new();
                for expanded in expand_brace_glob_once(d) {
                    for (pos, ch) in expanded.char_indices() {
                        if ch == '/' && pos > 0 {
                            let prefix = &expanded[..pos];
                            // Skip bare scope prefixes like `@acme` (which alone isn't a package).
                            if !(prefix.starts_with('@') && !prefix.contains('/')) {
                                if let Ok(pm) = compile_glob_matcher(prefix, path_ci) {
                                    prefix_path_matchers.push(pm);
                                }
                                if let Ok(nm) = compile_glob_matcher(prefix, false) {
                                    prefix_name_matchers.push(nm);
                                }
                            }
                        }
                    }
                }
                Ok(CompiledDenyMatcher {
                    raw: d,
                    path_matcher: compile_glob_matcher(d, path_ci)?,
                    name_matcher: compile_glob_matcher(d, false)?,
                    prefix_path_matchers,
                    prefix_name_matchers,
                })
            })
            .collect::<Result<Vec<_>, LpmError>>()?;

        let mut relocated_dirs_by_base: HashMap<&str, Vec<&str>> = HashMap::new();
        for (new_dir, list) in relocated_renamed {
            for bm in list {
                relocated_dirs_by_base
                    .entry(bm.rel_dir.as_str())
                    .or_default()
                    .push(new_dir.as_str());
            }
        }
        for dirs in relocated_dirs_by_base.values_mut() {
            dirs.sort_unstable();
            dirs.dedup();
        }

        let head_by_dir_norm: HashMap<String, (&str, &str)> = head_rel_dirs
            .iter()
            .zip(head_names.iter())
            .map(|(d, n)| (normalize_dir_key(d, path_ci), (d.as_str(), n.as_str())))
            .collect();

        for bm in base_members {
            let matched_from_rules: Vec<&(&str, GlobMatcher, GlobMatcher)> = from_matchers
                .iter()
                .filter(|(_, fpm, fnm)| fpm.is_match(&bm.rel_dir) || fnm.is_match(&bm.name))
                .collect();
            let matched_deny_rules: Vec<&CompiledDenyMatcher<'_>> = deny_matchers
                .iter()
                .filter(|dm| dm.targets_member(&bm.rel_dir, &bm.name, path_ci))
                .collect();
            if matched_from_rules.is_empty() && matched_deny_rules.is_empty() {
                continue;
            }
            let bm_norm = normalize_dir_key(&bm.rel_dir, path_ci);
            let check_relocated =
                |new_dirs: &[&str], findings: &mut BTreeSet<PolicyTamperingFinding>| {
                    let mut sorted_dirs: Vec<&str> = new_dirs.to_vec();
                    sorted_dirs.sort_unstable();
                    sorted_dirs.dedup();
                    for new_dir in sorted_dirs {
                        if normalize_dir_key(new_dir, path_ci) == bm_norm {
                            continue;
                        }
                        let new_name = head_by_dir.get(new_dir).copied().unwrap_or(&bm.name);
                        let from_ok = matched_from_rules
                            .iter()
                            .all(|(_, fpm, fnm)| fpm.is_match(new_dir) || fnm.is_match(new_name));
                        let deny_ok = matched_deny_rules
                            .iter()
                            .all(|dm| dm.targets_member(new_dir, new_name, path_ci));
                        if !from_ok || !deny_ok {
                            findings.insert(PolicyTamperingFinding {
                                code: "governed_member_removed_or_renamed",
                                rule: "workspace.boundaries",
                                detail: format!(
                                    "governed workspace member `{}` moved from `{}` to `{new_dir}` (`{new_name}`), leaving base boundary rules uncovered",
                                    bm.name, bm.rel_dir
                                ),
                                base_value: format!("{} ({})", bm.name, bm.rel_dir),
                                head_value: format!("{new_name} ({new_dir})"),
                            });
                        }
                    }
                };
            match head_by_dir_norm.get(&bm_norm).copied() {
                None => {
                    let same_name_dirs = head_dirs_by_name.get(bm.name.as_str());
                    if let Some(new_dirs) = same_name_dirs {
                        check_relocated(new_dirs, &mut findings);
                    }
                    if let Some(new_dirs) = relocated_dirs_by_base.get(bm.rel_dir.as_str()) {
                        check_relocated(new_dirs, &mut findings);
                    }
                    // Distinguish workspace eviction (`!packages/core` or symlink swap
                    // while package/source files remain outside live head members, even
                    // if a decoy reclaimed `bm.name` elsewhere) from legitimate deletion
                    // or same-name moves (including moving into a subdirectory like
                    // `packages/core/main` or leaving a non-source `README.md`/`.env.local`).
                    if evicted_occupied_dirs.contains(&bm.rel_dir) {
                        findings.insert(PolicyTamperingFinding {
                            code: "governed_member_removed_or_renamed",
                            rule: "workspace.boundaries",
                            detail: format!(
                                "governed workspace member `{}` ({}) from base commit is no longer in workspace membership at head",
                                bm.name, bm.rel_dir
                            ),
                            base_value: format!("{} ({})", bm.name, bm.rel_dir),
                            head_value: "<not_in_workspaces>".to_string(),
                        });
                    }
                }
                Some((head_dir, head_name)) if head_name != bm.name => {
                    // 1. Check whether the original member relocated elsewhere while
                    //    a differently named stub package took over its old directory
                    //    (either preserving `bm.name` or moved+renamed).
                    if let Some(new_dirs) = head_dirs_by_name.get(bm.name.as_str()) {
                        check_relocated(new_dirs, &mut findings);
                    }
                    if let Some(new_dirs) = relocated_dirs_by_base.get(bm.rel_dir.as_str()) {
                        check_relocated(new_dirs, &mut findings);
                    }
                    // 2. EVERY base rule that previously matched `(bm.rel_dir, bm.name)`
                    //    must still match `(head_dir, head_name)`.
                    let all_from_still_match = matched_from_rules
                        .iter()
                        .all(|(_, fpm, fnm)| fpm.is_match(head_dir) || fnm.is_match(head_name));
                    let all_deny_still_match = matched_deny_rules
                        .iter()
                        .all(|dm| dm.targets_member(head_dir, head_name, path_ci));
                    if !all_from_still_match || !all_deny_still_match {
                        findings.insert(PolicyTamperingFinding {
                            code: "governed_member_removed_or_renamed",
                            rule: "workspace.boundaries",
                            detail: format!(
                                "governed workspace member `{}` ({}) was renamed to `{head_name}`, leaving base boundary rules uncovered",
                                bm.name, bm.rel_dir
                            ),
                            base_value: bm.name.clone(),
                            head_value: head_name.to_owned(),
                        });
                    }
                }
                Some(_) => {
                    if let Some(new_dirs) = relocated_dirs_by_base.get(bm.rel_dir.as_str()) {
                        check_relocated(new_dirs, &mut findings);
                    }
                }
            }
        }
    }

    // 5. Semantic member-pair coverage diff — ONLY when `base_pairs` is NOT a
    //    subset of `head_pairs` (`O(1)` fast path when policies are identical or
    //    strictly additive!). Uses `O(M)` working memory per source and stops
    //    early once `MAX_COVERAGE_REDUCED_FINDINGS` are recorded.
    if !base_pairs.is_empty() && !base_pairs.is_subset(&head_pairs) {
        struct RuleMatchSet {
            from_ids: Vec<usize>,
            deny_mask: Vec<bool>,
        }
        let m_count = head_rel_dirs.len();
        let compile_rule_sets =
            |pairs: &BTreeSet<(String, String)>| -> Result<Vec<RuleMatchSet>, LpmError> {
                let mut out = Vec::with_capacity(pairs.len());
                for (f, d) in pairs {
                    let fpm = compile_glob_matcher(f, path_ci)?;
                    let fnm = compile_glob_matcher(f, false)?;
                    let dpm = compile_glob_matcher(d, path_ci)?;
                    let dnm = compile_glob_matcher(d, false)?;
                    let mut from_ids = Vec::new();
                    let mut deny_mask = vec![false; m_count];
                    for i in 0..m_count {
                        if fpm.is_match(&head_rel_dirs[i]) || fnm.is_match(&head_names[i]) {
                            from_ids.push(i);
                        }
                        if dpm.is_match(&head_rel_dirs[i]) || dnm.is_match(&head_names[i]) {
                            deny_mask[i] = true;
                        }
                    }
                    if !from_ids.is_empty() {
                        out.push(RuleMatchSet {
                            from_ids,
                            deny_mask,
                        });
                    }
                }
                Ok(out)
            };

        let removed_base_pairs: BTreeSet<(String, String)> =
            base_pairs.difference(&head_pairs).cloned().collect();
        let removed_sets = compile_rule_sets(&removed_base_pairs)?;
        let head_sets = compile_rule_sets(&head_pairs)?;

        // Collect unique source members affected by removed rules (O(M)).
        let mut affected_sources: Vec<usize> = Vec::new();
        let mut src_seen = vec![false; m_count];
        for set in &removed_sets {
            for &s in &set.from_ids {
                if !src_seen[s] {
                    src_seen[s] = true;
                    affected_sources.push(s);
                }
            }
        }
        affected_sources.sort_unstable();

        let mut head_mask = vec![false; m_count];
        let mut base_mask = vec![false; m_count];
        let mut emitted = 0usize;
        let mut has_more = false;
        'outer: for &s in &affected_sources {
            head_mask.fill(false);
            for h in &head_sets {
                if h.from_ids.binary_search(&s).is_ok() {
                    for (d, &denied) in h.deny_mask.iter().enumerate() {
                        if denied {
                            head_mask[d] = true;
                        }
                    }
                }
            }
            base_mask.fill(false);
            for r in &removed_sets {
                if r.from_ids.binary_search(&s).is_ok() {
                    for (d, &denied) in r.deny_mask.iter().enumerate() {
                        if denied {
                            base_mask[d] = true;
                        }
                    }
                }
            }
            for d in 0..m_count {
                if s == d || !base_mask[d] || head_mask[d] {
                    continue;
                }
                if emitted < MAX_COVERAGE_REDUCED_FINDINGS {
                    findings.insert(PolicyTamperingFinding {
                        code: "boundary_coverage_reduced",
                        rule: "workspace.boundaries",
                        detail: format!(
                            "edge `{}` ({}) -> `{}` ({}) was denied under base policy but is permitted under head policy",
                            head_names[s], head_rel_dirs[s], head_names[d], head_rel_dirs[d]
                        ),
                        base_value: format!("deny {} -> {}", head_rel_dirs[s], head_rel_dirs[d]),
                        head_value: "allowed".to_string(),
                    });
                    emitted += 1;
                } else {
                    has_more = true;
                    break 'outer;
                }
            }
        }
        if has_more {
            findings.insert(PolicyTamperingFinding {
                code: "boundary_coverage_reduced",
                rule: "workspace.boundaries",
                detail: format!(
                    "... and additional member pair(s) beyond the first {MAX_COVERAGE_REDUCED_FINDINGS} lost boundary coverage"
                ),
                base_value: format!(">{MAX_COVERAGE_REDUCED_FINDINGS} denied pairs"),
                head_value: "allowed".to_string(),
            });
        }
    }

    Ok(findings.into_iter().collect())
}

fn is_untracked_build_artifact_dir_name(name: &str) -> bool {
    matches!(
        name,
        "dist" | "build" | "coverage" | ".turbo" | ".next" | ".nuxt" | ".cache"
    )
}

/// Read the first-hop symbolic target (`ref: <target>`, or a filesystem symlink
/// target under `core.preferSymlinkRefs`) directly from the repository's `HEAD`
/// without recursing chained symrefs (used both for the Git < 2.39 fallback
/// where `--no-recurse` is absent and to cross-check raw `HEAD` against NUL
/// truncation on the files backend).
fn read_head_first_hop_ref(git_toplevel: &Path) -> Result<Option<String>, LpmError> {
    use std::io::Read as _;

    let head_path_out =
        run_hardened_git_no_replace(git_toplevel, &["rev-parse", "--git-path", "HEAD"])?;
    if !head_path_out.status.success() {
        return Ok(None);
    }
    let Ok(head_rel_raw) = std::str::from_utf8(&head_path_out.stdout) else {
        return Ok(None);
    };
    let head_rel_no_nl = head_rel_raw.strip_suffix('\n').unwrap_or(head_rel_raw);
    let head_rel = head_rel_no_nl.strip_suffix('\r').unwrap_or(head_rel_no_nl);
    if head_rel.is_empty() {
        return Ok(None);
    }
    let head_path = if Path::new(head_rel).is_absolute() {
        PathBuf::from(head_rel)
    } else {
        git_toplevel.join(head_rel)
    };
    let Ok(meta) = head_path.symlink_metadata() else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        let Ok(link_target) = std::fs::read_link(&head_path) else {
            return Ok(None);
        };
        let Some(target_str) = link_target.to_str() else {
            return Ok(None);
        };
        let normalized = target_str.strip_prefix("./").unwrap_or(target_str);
        return Ok((!normalized.is_empty()
            && !normalized.contains('\0')
            && !normalized.contains('\n')
            && !normalized.contains('\r'))
        .then(|| normalized.to_owned()));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let Ok(file) = std::fs::File::open(&head_path) else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    if file.take(1025).read_to_end(&mut buf).is_err() || buf.len() > 1024 {
        return Ok(None);
    }
    let Ok(contents) = std::str::from_utf8(&buf) else {
        return Ok(None);
    };
    if contents.contains('\0') {
        return Ok(None);
    }
    let without_nl = contents.strip_suffix('\n').unwrap_or(contents);
    let line = without_nl.strip_suffix('\r').unwrap_or(without_nl);
    if line.contains('\n') || line.contains('\r') {
        return Ok(None);
    }
    // Match Git's `sane_ctype` (`GIT_SPACE`: space and horizontal tab on a
    // single line, excluding `\x0b`, `\x0c`, and Unicode whitespace) so valid
    // branch names ending in Unicode whitespace (e.g. U+00A0) are preserved
    // while `\x0b`/`\x0c` corruption is not silently stripped.
    let git_ws = [' ', '\t'];
    Ok(line
        .strip_prefix("ref:")
        .map(|target| target.trim_matches(git_ws).to_owned()))
}

/// Returns `true` ONLY when `HEAD` is a genuinely unborn local branch
/// (`refs/heads/...` that does not exist in git's ref store or on disk),
/// propagating subprocess spawn errors and returning `false` for non-branch
/// symbolic targets, detached/corrupt `HEAD`, or filesystem errors other than
/// `NotFound`.
fn is_git_head_unborn(git_toplevel: &Path) -> Result<bool, LpmError> {
    let sym = run_hardened_git_no_replace(
        git_toplevel,
        &["symbolic-ref", "--no-recurse", "-q", "HEAD"],
    )?;
    // Git < 2.39 does not support `--no-recurse` (exits 129); read the single-hop
    // `ref:` target directly from `HEAD` rather than calling recursive `symbolic-ref`.
    let ref_name = if sym.status.code() == Some(129) {
        let Some(target) = read_head_first_hop_ref(git_toplevel)? else {
            return Ok(false);
        };
        target
    } else {
        if !sym.status.success() {
            return Ok(false);
        }
        let Ok(ref_name_raw) = std::str::from_utf8(&sym.stdout) else {
            return Ok(false);
        };
        let without_nl = ref_name_raw.strip_suffix('\n').unwrap_or(ref_name_raw);
        let line = without_nl.strip_suffix('\r').unwrap_or(without_nl);
        if line.contains('\n') || line.contains('\r') {
            return Ok(false);
        }
        line.to_owned()
    };
    if !ref_name.starts_with("refs/heads/") || ref_name.len() == "refs/heads/".len() {
        return Ok(false);
    }
    let valid_ref = run_hardened_git_no_replace(git_toplevel, &["check-ref-format", &ref_name])?;
    if !valid_ref.status.success() {
        return Ok(false);
    }
    let rev = run_hardened_git_no_replace(git_toplevel, &["rev-parse", "--verify", "-q", "HEAD"])?;
    if rev.status.code() != Some(1) {
        return Ok(false);
    }
    let show_ref =
        run_hardened_git_no_replace(git_toplevel, &["show-ref", "--verify", "-q", &ref_name])?;
    if show_ref.status.code() != Some(1) {
        return Ok(false);
    }
    // On reftable repositories there are no loose ref files on disk; require
    // `show-ref --exists` to report explicit absence (exit 2) so dangling or
    // cyclic symbolic branches (exit 0) and ref-store errors (exit 1) are
    // rejected.
    let fmt = run_hardened_git_no_replace(git_toplevel, &["rev-parse", "--show-ref-format"])?;
    if fmt.status.success()
        && std::str::from_utf8(&fmt.stdout).is_ok_and(|s| s.trim() == "reftable")
    {
        let exists =
            run_hardened_git_no_replace(git_toplevel, &["show-ref", "--exists", &ref_name])?;
        return Ok(exists.status.code() == Some(2));
    }
    // Verify the raw `HEAD` file/symlink directly on the files backend too so
    // corrupt `HEAD` contents truncated at a NUL byte by git's C string parser
    // are rejected even on modern Git.
    if read_head_first_hop_ref(git_toplevel)?.as_deref() != Some(ref_name.as_str()) {
        return Ok(false);
    }
    let git_path =
        run_hardened_git_no_replace(git_toplevel, &["rev-parse", "--git-path", &ref_name])?;
    if !git_path.status.success() {
        return Ok(false);
    }
    let Ok(rel_ref_raw) = std::str::from_utf8(&git_path.stdout) else {
        return Ok(false);
    };
    let rel_ref_no_nl = rel_ref_raw.strip_suffix('\n').unwrap_or(rel_ref_raw);
    let rel_ref_path = rel_ref_no_nl.strip_suffix('\r').unwrap_or(rel_ref_no_nl);
    if rel_ref_path.is_empty() {
        return Ok(false);
    }
    let full_ref_path = if Path::new(rel_ref_path).is_absolute() {
        PathBuf::from(rel_ref_path)
    } else {
        git_toplevel.join(rel_ref_path)
    };
    Ok(matches!(
        full_ref_path.symlink_metadata(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    ))
}

/// Compute the set of vanished base member `rel_dir` values that are still
/// occupied outside any live head workspace member directories (so moving
/// `packages/core` into `packages/core/main` is not misclassified as eviction).
///
/// Batches git inspection into at most two repository-wide queries (`ls-tree`
/// on `HEAD` and `ls-files --cached --stage`) once per run — zero git
/// subprocesses when no vanished base member directory exists on disk — walks
/// enclosing vanished candidates up to the first live head member with
/// `path_ci`-aware ownership, fails closed on git errors (falling back to the
/// index only on genuinely unborn orphan branches), treats tracked symlinks
/// (`120000`) and submodules (`160000`) as occupied even when the package name
/// exists elsewhere, and recurses subdirectories during the untracked disk walk
/// so nested leftover build artifacts do not false-alarm on deletion.
#[allow(clippy::too_many_arguments)]
fn compute_evicted_occupied_base_dirs(
    canonical_root: &Path,
    git_toplevel: &Path,
    ws_git_prefix: &str,
    base_members: &[BaseMemberRecord],
    head_rel_dirs: &[String],
    head_names: &[String],
    path_ci: bool,
) -> Result<HashSet<String>, LpmError> {
    let head_by_dir_norm: HashSet<String> = head_rel_dirs
        .iter()
        .map(|d| normalize_dir_key(d, path_ci))
        .collect();
    let head_name_set: HashSet<&str> = head_names.iter().map(String::as_str).collect();

    struct VanishedCandidate<'a> {
        rel_dir: &'a str,
        dir_norm: String,
        same_name_exists_elsewhere: bool,
    }

    let mut occupied: HashSet<String> = HashSet::new();
    let mut candidates: Vec<VanishedCandidate<'_>> = Vec::new();
    let mut seen_cand_rel_dirs: HashSet<&str> = HashSet::new();
    for bm in base_members {
        let bm_norm = normalize_dir_key(&bm.rel_dir, path_ci);
        if head_by_dir_norm.contains(&bm_norm) {
            continue;
        }
        if bm.rel_dir == "." {
            occupied.insert(bm.rel_dir.clone());
            continue;
        }
        let root_path = canonical_root.join(&bm.rel_dir);
        let Ok(meta) = root_path.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            occupied.insert(bm.rel_dir.clone());
            continue;
        }
        if seen_cand_rel_dirs.insert(bm.rel_dir.as_str()) {
            candidates.push(VanishedCandidate {
                rel_dir: bm.rel_dir.as_str(),
                dir_norm: bm_norm,
                same_name_exists_elsewhere: head_name_set.contains(bm.name.as_str()),
            });
        }
    }

    if candidates.is_empty() {
        return Ok(occupied);
    }

    enum TrackedOwner {
        Vanished(Vec<usize>),
        LiveHead,
    }

    // Ownership map combining vanished candidates and non-root live head
    // members. Walking ancestors from a tracked path stops at the first
    // `LiveHead` (so files inside a live nested child member do not blame an
    // enclosing vanished parent) and credits every enclosing `Vanished`
    // candidate (so nested vanished base members and case-colliding base
    // members on `path_ci` platforms are all evaluated).
    let mut owner_map: HashMap<String, TrackedOwner> =
        HashMap::with_capacity(candidates.len() + head_rel_dirs.len());
    for head_dir in head_rel_dirs {
        if head_dir != "." && !head_dir.is_empty() {
            owner_map.insert(normalize_dir_key(head_dir, path_ci), TrackedOwner::LiveHead);
        }
    }
    for (idx, cand) in candidates.iter().enumerate() {
        match owner_map.get_mut(&cand.dir_norm) {
            Some(TrackedOwner::Vanished(list)) => list.push(idx),
            _ => {
                owner_map.insert(cand.dir_norm.clone(), TrackedOwner::Vanished(vec![idx]));
            }
        }
    }

    let collect_tracked_vanished_owners = |ws_rel: &str, out_indices: &mut Vec<usize>| {
        out_indices.clear();
        let lowered: std::borrow::Cow<'_, str> = if path_ci {
            std::borrow::Cow::Owned(ws_rel.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(ws_rel)
        };
        if let Some(owner) = owner_map.get(lowered.as_ref()) {
            match owner {
                TrackedOwner::LiveHead => return,
                TrackedOwner::Vanished(list) => out_indices.extend_from_slice(list),
            }
        }
        let mut cursor = lowered.rsplit_once('/').map(|(d, _)| d);
        while let Some(dir) = cursor {
            if let Some(owner) = owner_map.get(dir) {
                match owner {
                    TrackedOwner::LiveHead => return,
                    TrackedOwner::Vanished(list) => out_indices.extend_from_slice(list),
                }
            }
            cursor = dir.rsplit_once('/').map(|(d, _)| d);
        }
    };

    let mut non_root_head_git_prefixes: Option<Vec<String>> = None;

    // 1. Batched git check (at most two git calls total across all vanished dirs).
    //    Use `ls-tree -r -z` and `ls-files --cached --stage -z` so git entry
    //    modes (`120000` symlink, `160000` gitlink) are preserved even when
    //    `core.symlinks=false` materializes symlinks as regular files on disk.
    //    Omit the case-sensitive `:(literal)` workspace prefix filter on
    //    `path_ci` platforms so case-variant workspace prefixes still match.
    let ws_prefix_spec =
        (!ws_git_prefix.is_empty() && !path_ci).then(|| format!(":(literal){ws_git_prefix}"));
    let mut ls_tree_args: Vec<&str> = vec!["ls-tree", "-r", "-z", "HEAD"];
    let mut ls_files_args: Vec<&str> = vec!["ls-files", "--cached", "--stage", "-z"];
    if let Some(ref spec) = ws_prefix_spec {
        ls_tree_args.extend(["--", spec.as_str()]);
        ls_files_args.extend(["--", spec.as_str()]);
    }

    let mut matched_cand_indices: Vec<usize> = Vec::new();
    for git_args in [ls_tree_args, ls_files_args] {
        if candidates.iter().all(|c| occupied.contains(c.rel_dir)) {
            break;
        }
        let out = run_hardened_git_no_replace(git_toplevel, &git_args)?;
        if !out.status.success() {
            // Allow a genuinely unborn `HEAD` (orphan branch with no commit
            // yet) to fall through to `ls-files --cached --stage` instead of
            // failing, while still failing closed on corrupt/detached `HEAD`.
            if git_args[0] == "ls-tree" && is_git_head_unborn(git_toplevel)? {
                continue;
            }
            return Err(LpmError::Workspace(format!(
                "failed to run `git {}` while verifying evicted workspace directories: {}",
                git_args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        for rec in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let meta_bytes = &rec[..tab_pos];
            let path_bytes = &rec[tab_pos + 1..];
            let mode_bytes = meta_bytes.split(|&b| b == b' ').next().unwrap_or_default();
            let is_git_symlink_or_gitlink = mode_bytes == b"120000" || mode_bytes == b"160000";

            let Ok(git_rel) = std::str::from_utf8(path_bytes) else {
                // Fail closed if a non-UTF-8 tracked path sits inside a vanished
                // candidate directory (while still respecting nested live head
                // member ownership).
                let live_prefixes = non_root_head_git_prefixes.get_or_insert_with(|| {
                    head_rel_dirs
                        .iter()
                        .filter(|d| *d != "." && !d.is_empty())
                        .map(|d| {
                            if ws_git_prefix.is_empty() {
                                format!("{d}/")
                            } else {
                                format!("{ws_git_prefix}/{d}/")
                            }
                        })
                        .collect()
                });
                let bytes_has_prefix = |haystack: &[u8], prefix: &[u8]| -> bool {
                    haystack.len() >= prefix.len()
                        && if path_ci {
                            haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
                        } else {
                            &haystack[..prefix.len()] == prefix
                        }
                };
                for cand in &candidates {
                    if occupied.contains(cand.rel_dir) {
                        continue;
                    }
                    let prefix = if ws_git_prefix.is_empty() {
                        format!("{}/", cand.rel_dir)
                    } else {
                        format!("{ws_git_prefix}/{}/", cand.rel_dir)
                    };
                    let pbytes = prefix.as_bytes();
                    if !bytes_has_prefix(path_bytes, pbytes) {
                        continue;
                    }
                    let inside_nested_live = live_prefixes.iter().any(|hp| {
                        let hbytes = hp.as_bytes();
                        hbytes.len() > pbytes.len()
                            && bytes_has_prefix(hbytes, pbytes)
                            && bytes_has_prefix(path_bytes, hbytes)
                    });
                    if !inside_nested_live {
                        occupied.insert(cand.rel_dir.to_owned());
                    }
                }
                continue;
            };
            let ws_rel = if ws_git_prefix.is_empty() {
                git_rel
            } else if path_ci {
                if git_rel.len() > ws_git_prefix.len()
                    && git_rel.as_bytes()[ws_git_prefix.len()] == b'/'
                    && git_rel[..ws_git_prefix.len()].eq_ignore_ascii_case(ws_git_prefix)
                {
                    &git_rel[ws_git_prefix.len() + 1..]
                } else {
                    continue;
                }
            } else if let Some(stripped) = git_rel
                .strip_prefix(ws_git_prefix)
                .and_then(|r| r.strip_prefix('/'))
            {
                stripped
            } else {
                continue;
            };
            collect_tracked_vanished_owners(ws_rel, &mut matched_cand_indices);
            if matched_cand_indices.is_empty()
                || matched_cand_indices
                    .iter()
                    .all(|&idx| occupied.contains(candidates[idx].rel_dir))
            {
                continue;
            }
            // Only count tracked entries that still exist in the working tree so
            // an uncommitted `rm -rf` of a deleted member does not false-alarm
            // while committed code, symlinks, or submodules under `dist/` or
            // `node_modules/` are always caught.
            let Ok(meta) = canonical_root.join(ws_rel).symlink_metadata() else {
                continue;
            };
            let file_name = ws_rel.rsplit('/').next().unwrap_or(ws_rel);
            let is_code_or_link = is_git_symlink_or_gitlink
                || meta.file_type().is_symlink()
                || meta.is_dir()
                || file_name.eq_ignore_ascii_case("package.json")
                || is_js_ts_file_name(file_name);
            for &cand_idx in &matched_cand_indices {
                let cand = &candidates[cand_idx];
                if occupied.contains(cand.rel_dir) {
                    continue;
                }
                if !cand.same_name_exists_elsewhere || is_code_or_link {
                    occupied.insert(cand.rel_dir.to_owned());
                }
            }
        }
    }

    // 2. Check untracked working-tree files on disk for candidates not already
    //    flagged by git, ignoring untracked package-manager (`node_modules`,
    //    `.lpm`) and local build-output dirs and always recursing subdirectories
    //    so nested build artifacts do not false-alarm on full deletion.
    const MAX_EVICTION_WALK_ENTRIES: usize = 4_096;
    for cand in &candidates {
        if occupied.contains(cand.rel_dir) {
            continue;
        }
        let mut stack: Vec<(PathBuf, String)> =
            vec![(canonical_root.join(cand.rel_dir), cand.rel_dir.to_owned())];
        let mut entries_seen = 0usize;
        let mut found_occupied = false;
        'walk: while let Some((dir, cur_rel)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                found_occupied = true;
                break 'walk;
            };
            for entry in entries {
                entries_seen += 1;
                if entries_seen > MAX_EVICTION_WALK_ENTRIES {
                    found_occupied = true;
                    break 'walk;
                }
                let Ok(entry) = entry else {
                    found_occupied = true;
                    break 'walk;
                };
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let child_rel = format!("{cur_rel}/{name_str}");
                let child_norm = normalize_dir_key(&child_rel, path_ci);
                if head_by_dir_norm.contains(&child_norm) {
                    continue;
                }
                if matches!(name_str.as_ref(), "node_modules" | ".lpm") {
                    continue;
                }
                let child_path = entry.path();
                let Ok(child_meta) = child_path.symlink_metadata() else {
                    continue;
                };
                if child_meta.file_type().is_symlink() {
                    found_occupied = true;
                    break 'walk;
                }
                if child_meta.is_dir() {
                    if is_untracked_build_artifact_dir_name(name_str.as_ref()) {
                        continue;
                    }
                    stack.push((child_path, child_rel));
                    continue;
                }
                if matches!(name_str.as_ref(), ".DS_Store" | "Thumbs.db") {
                    continue;
                }
                if !cand.same_name_exists_elsewhere
                    || name_str.eq_ignore_ascii_case("package.json")
                    || is_js_ts_file_name(&name_str)
                {
                    found_occupied = true;
                    break 'walk;
                }
            }
        }
        if found_occupied {
            occupied.insert(cand.rel_dir.to_owned());
        }
    }

    Ok(occupied)
}

fn is_js_ts_file_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
}

fn is_base_relocation_source_file(ws_path: &str, base_rel_dir: &str) -> bool {
    if !is_js_ts_file_name(ws_path) {
        return false;
    }
    let lower = ws_path.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return false;
    }
    let member_sub = ws_path
        .strip_prefix(base_rel_dir)
        .and_then(|r| r.strip_prefix('/'))
        .unwrap_or(ws_path);
    // Skip top-level committed build/coverage/test directories (only at the
    // first segment so `src/build/index.ts` and `src/spec/parser.ts` stay
    // tracked) and Jest `__tests__`/`__mocks__` directories at any depth.
    let dir_count = member_sub.matches('/').count();
    for (idx, seg) in member_sub.split('/').take(dir_count).enumerate() {
        if matches!(
            seg,
            "node_modules" | ".git" | ".lpm" | "__tests__" | "__mocks__"
        ) {
            return false;
        }
        if idx == 0
            && matches!(
                seg,
                "dist" | "build" | "coverage" | ".turbo" | "test" | "tests" | "spec" | "specs"
            )
        {
            return false;
        }
    }
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    // Exclude tool/bundler/test config boilerplate and test/spec files on the
    // base side so shared configs never false-alarm and keeping test files
    // cannot dilute a hollowed implementation.
    if file_name.contains(".config.")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.starts_with(".eslintrc")
        || file_name.starts_with(".prettierrc")
        || file_name.starts_with(".babelrc")
    {
        return false;
    }
    true
}

fn is_base_relocation_fallback_file(ws_path: &str, base_rel_dir: &str) -> bool {
    if !is_js_ts_file_name(ws_path) {
        return false;
    }
    let member_sub = ws_path
        .strip_prefix(base_rel_dir)
        .and_then(|r| r.strip_prefix('/'))
        .unwrap_or(ws_path);
    let dir_count = member_sub.matches('/').count();
    for seg in member_sub.split('/').take(dir_count) {
        if matches!(seg, "node_modules" | ".git" | ".lpm") {
            return false;
        }
    }
    true
}

fn is_module_import_or_reexport_line(trimmed: &str) -> bool {
    // Reject multi-statement lines (`import 'a'; doWork();`) so implementation
    // statements sharing a line with an import are never dropped.
    if let Some((_, after_semi)) = trimmed.split_once(';')
        && !after_semi.trim().is_empty()
    {
        return false;
    }
    fn after_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
        let rest = s.strip_prefix(kw)?;
        let first = rest.chars().next()?;
        if first.is_alphanumeric() || first == '_' || first == '$' {
            return None;
        }
        Some(rest.trim_start())
    }
    if let Some(rest) = after_kw(trimmed, "import") {
        // Match ES module import statements only (`import 'x'`, `import "x"`,
        // `import { ... }`, `import * as ...`, `import defaultName ...`,
        // `import type ...`, including Unicode default identifiers), rejecting
        // `import(...)`, `import.meta`, `import: string;`, `import?: boolean;`,
        // and `import<T>(...)`.
        return rest.chars().next().is_some_and(|ch| {
            matches!(ch, '\'' | '"' | '{' | '*') || ch.is_alphabetic() || ch == '_' || ch == '$'
        });
    }
    let has_from_quote = |s: &str| -> bool {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 4 < bytes.len() {
            if &bytes[i..i + 4] == b"from" {
                let prev_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'$');
                if prev_ok {
                    let after = s[i + 4..].trim_start();
                    if after.starts_with('\'') || after.starts_with('"') {
                        return true;
                    }
                }
            }
            i += 1;
        }
        false
    };
    if let Some(rest) = after_kw(trimmed, "export") {
        let rest = after_kw(rest, "type").unwrap_or(rest);
        return (rest.starts_with('{') || rest.starts_with('*')) && has_from_quote(rest);
    }
    if let Some(rest) = trimmed.strip_prefix('}') {
        return after_kw(rest.trim_start(), "from")
            .is_some_and(|after| after.starts_with('\'') || after.starts_with('"'));
    }
    false
}

/// Extract `(code_lines, all_lines)` from a JS/TS source buffer after stripping
/// comments and punctuation-only lines (`{`, `}`, `};`). `code_lines` excludes
/// `import` / `export ... from` module-specifier lines so import path updates
/// during legitimate extractions do not falsely drop intactness below 2/3,
/// while `all_lines` supports pure barrel files that only re-export modules.
fn extract_code_line_sets(bytes: &[u8]) -> (HashSet<String>, HashSet<String>) {
    let text = String::from_utf8_lossy(bytes);
    let mut code_lines = HashSet::new();
    let mut all_lines = HashSet::new();
    let mut in_block_comment = false;
    for raw_line in text.lines() {
        let mut cleaned = String::with_capacity(raw_line.len());
        let mut chars = raw_line.chars().peekable();
        let mut quote: Option<char> = None;
        let mut escaped = false;
        while let Some(ch) = chars.next() {
            if in_block_comment {
                if ch == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    in_block_comment = false;
                }
                continue;
            }
            if let Some(q) = quote {
                cleaned.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'/') {
                break;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                in_block_comment = true;
                continue;
            }
            if matches!(ch, '\'' | '"' | '`') {
                quote = Some(ch);
            }
            cleaned.push(ch);
        }
        let trimmed = cleaned.trim();
        let alnum_count = trimmed
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric())
            .count();
        if alnum_count >= 2 {
            let owned = trimmed.to_owned();
            if !is_module_import_or_reexport_line(trimmed) {
                code_lines.insert(owned.clone());
            }
            all_lines.insert(owned);
        }
    }
    (code_lines, all_lines)
}

fn multiset_retains_two_thirds(
    kept: &HashMap<String, usize>,
    base: &HashMap<String, usize>,
) -> bool {
    let total: usize = base.values().sum();
    if total == 0 {
        return false;
    }
    let retained: usize = base
        .iter()
        .map(|(k, &b_cnt)| kept.get(k).copied().unwrap_or(0).min(b_cnt))
        .sum();
    retained.saturating_mul(3) >= total.saturating_mul(2)
}

/// Returns `true` when at least two-thirds of the base file's significant
/// implementation code lines remain intact (or, for tiny import-heavy wiring
/// files with `<= 3` non-import lines, `<= 300` code bytes, and `>= 4` total
/// lines, when at least two-thirds of all non-comment lines AND two-thirds of
/// every non-empty AST profile bucket — runtime references, function-body
/// references, dynamic imports, body literals, JSX presence, JSX tags/attributes,
/// JSX text, local value/type exports, large string/template/regex literals, value
/// structural symbols, destructuring/assignment binding keys, and type/ambient
/// declarations — remain intact with no unsignaled non-empty function body; or,
/// for pure barrel files with zero implementation lines, when at least one base
/// line survives).
fn source_retains_two_thirds_of(
    kept_bytes: &[u8],
    kept_path_hint: &str,
    base_bytes: &[u8],
    base_path_hint: &str,
) -> bool {
    let (base_code, base_all) = extract_code_line_sets(base_bytes);
    let (kept_code, kept_all) = extract_code_line_sets(kept_bytes);
    if !base_code.is_empty() {
        let shared = base_code.iter().filter(|l| kept_code.contains(*l)).count();
        if shared.saturating_mul(3) >= base_code.len().saturating_mul(2) {
            return true;
        }
        const MAX_SMALL_WIRING_CODE_BYTES: usize = 300;
        let base_code_bytes: usize = base_code.iter().map(String::len).sum();
        if base_code.len() <= 3
            && base_all.len() >= 4
            && base_code_bytes <= MAX_SMALL_WIRING_CODE_BYTES
            && !kept_code.is_empty()
        {
            let shared_all = base_all.iter().filter(|l| kept_all.contains(*l)).count();
            if shared_all.saturating_mul(3) < base_all.len().saturating_mul(2) {
                return false;
            }
            let base_text = String::from_utf8_lossy(base_bytes);
            let Some(base_prof) =
                lpm_ast::edges::extract_small_wiring_ast_profile(&base_text, base_path_hint)
            else {
                return false;
            };
            if base_prof.has_unsignaled_function_body {
                return false;
            }
            let kept_text = String::from_utf8_lossy(kept_bytes);
            let Some(kept_prof) =
                lpm_ast::edges::extract_small_wiring_ast_profile(&kept_text, kept_path_hint)
            else {
                return false;
            };
            let mut checked_any = false;
            if !base_prof.runtime_ids.is_empty() {
                if !multiset_retains_two_thirds(&kept_prof.runtime_ids, &base_prof.runtime_ids) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_ids,
                    &base_prof.function_body_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.dynamic_imports.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.dynamic_imports,
                    &base_prof.dynamic_imports,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_dynamic_imports.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_dynamic_imports,
                    &base_prof.function_body_dynamic_imports,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_literal_tokens.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_literal_tokens,
                    &base_prof.function_body_literal_tokens,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if base_prof.function_body_literal_bytes >= 16 {
                if kept_prof.function_body_literal_bytes.saturating_mul(3)
                    < base_prof.function_body_literal_bytes.saturating_mul(2)
                {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.jsx_text_tokens.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.jsx_text_tokens,
                    &base_prof.jsx_text_tokens,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if base_prof.jsx_text_bytes >= 16 {
                if kept_prof.jsx_text_bytes.saturating_mul(3)
                    < base_prof.jsx_text_bytes.saturating_mul(2)
                {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_jsx_text_tokens.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_jsx_text_tokens,
                    &base_prof.function_body_jsx_text_tokens,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if base_prof.function_body_jsx_text_bytes >= 16 {
                if kept_prof.function_body_jsx_text_bytes.saturating_mul(3)
                    < base_prof.function_body_jsx_text_bytes.saturating_mul(2)
                {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.local_export_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.local_export_ids,
                    &base_prof.local_export_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.local_type_export_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.local_type_export_ids,
                    &base_prof.local_type_export_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if base_prof.has_jsx && !kept_prof.has_jsx {
                return false;
            }
            if base_prof.has_top_level_jsx && !kept_prof.has_top_level_jsx {
                return false;
            }
            if !base_prof.jsx_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(&kept_prof.jsx_tag_ids, &base_prof.jsx_tag_ids) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_jsx_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_jsx_tag_ids,
                    &base_prof.function_body_jsx_tag_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.jsx_component_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.jsx_component_tag_ids,
                    &base_prof.jsx_component_tag_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_jsx_component_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_jsx_component_tag_ids,
                    &base_prof.function_body_jsx_component_tag_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.jsx_member_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.jsx_member_tag_ids,
                    &base_prof.jsx_member_tag_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_jsx_member_tag_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_jsx_member_tag_ids,
                    &base_prof.function_body_jsx_member_tag_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.jsx_attr_ids.is_empty() {
                if !multiset_retains_two_thirds(&kept_prof.jsx_attr_ids, &base_prof.jsx_attr_ids) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_jsx_attr_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_jsx_attr_ids,
                    &base_prof.function_body_jsx_attr_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.literal_tokens.is_empty()
                && (base_prof.literal_bytes >= 16 || base_prof.has_top_level_jsx)
            {
                if !multiset_retains_two_thirds(
                    &kept_prof.literal_tokens,
                    &base_prof.literal_tokens,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if base_prof.literal_bytes >= 16 {
                if kept_prof.literal_bytes.saturating_mul(3)
                    < base_prof.literal_bytes.saturating_mul(2)
                {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.value_structural_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.value_structural_ids,
                    &base_prof.value_structural_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.binding_key_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.binding_key_ids,
                    &base_prof.binding_key_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.function_body_binding_key_ids.is_empty() {
                if !multiset_retains_two_thirds(
                    &kept_prof.function_body_binding_key_ids,
                    &base_prof.function_body_binding_key_ids,
                ) {
                    return false;
                }
                checked_any = true;
            }
            if !base_prof.type_decl_ids.is_empty() {
                if !multiset_retains_two_thirds(&kept_prof.type_decl_ids, &base_prof.type_decl_ids)
                {
                    return false;
                }
                checked_any = true;
            }
            return checked_any;
        }
        return false;
    }
    !base_all.is_empty() && base_all.iter().any(|l| kept_all.contains(l))
}

/// Verify every path component of `rel_path` under `canonical_root` is a
/// non-symlink (and that the leaf is a regular file <= `max_bytes`), preventing
/// ancestor symlinks from redirecting relocation content checks outside the
/// workspace.
fn verified_no_symlink_file(
    canonical_root: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Option<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    let mut comps = rel_path.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(seg) = comps.next() {
        if seg == "." || seg == ".." {
            return None;
        }
        cur.push(seg);
        let meta = cur.symlink_metadata().ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if comps.peek().is_some() {
            if !meta.is_dir() {
                return None;
            }
        } else if !meta.is_file() || meta.len() > max_bytes {
            return None;
        }
    }
    Some(cur)
}

fn hash_git_blob_bytes(bytes: &[u8], use_sha256: bool) -> String {
    let header = format!("blob {}\0", bytes.len());
    if use_sha256 {
        let mut h = Sha256::new();
        h.update(header.as_bytes());
        h.update(bytes);
        hex::encode(h.finalize())
    } else {
        let mut h = Sha1::new();
        h.update(header.as_bytes());
        h.update(bytes);
        hex::encode(h.finalize())
    }
}

fn normalize_crlf_to_lf(bytes: &[u8]) -> Option<Vec<u8>> {
    if !bytes.windows(2).any(|w| w == b"\r\n") {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

fn find_longest_dir_owner(
    dir_map: &HashMap<String, usize>,
    ws_path: &str,
    path_ci: bool,
) -> Option<usize> {
    let lowered: std::borrow::Cow<'_, str> = if path_ci {
        std::borrow::Cow::Owned(ws_path.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(ws_path)
    };
    let mut cursor = lowered.rsplit_once('/').map(|(d, _)| d);
    while let Some(dir) = cursor {
        if let Some(&idx) = dir_map.get(dir) {
            return Some(idx);
        }
        cursor = dir.rsplit_once('/').map(|(d, _)| d);
    }
    None
}

#[derive(Clone, Copy)]
enum BlobOwner {
    Single(usize),
    Multiple,
}

/// Detect base members that were simultaneously moved (`git mv`) AND renamed
/// to a new package name (including when a stub package or overwritten stub
/// file remains at the original directory). Runs zero git subprocesses unless
/// at least one new head member appeared; uses O(files) single-pass longest-
/// prefix ownership, matches ONLY unique non-config JS/TS source blobs
/// (`>= 24` bytes), checks original-path content hashes so overwritten stubs
/// are caught, requires a majority of unique base source files when the old
/// directory keeps its original package name (preventing false alarms on
/// single-file refactors), and fails closed if git cannot read baseline trees
/// or blobs (e.g. partial clones).
#[allow(clippy::too_many_arguments)]
fn detect_moved_and_renamed_members(
    git_toplevel: &Path,
    base_commit: &str,
    ws_git_prefix: &str,
    canonical_root: &Path,
    base_members: &[BaseMemberRecord],
    head_rel_dirs: &[String],
    head_names: &[String],
    path_ci: bool,
) -> Result<HashMap<String, Vec<BaseMemberRecord>>, LpmError> {
    let head_by_dir_norm: HashMap<String, (&str, &str)> = head_rel_dirs
        .iter()
        .zip(head_names.iter())
        .map(|(d, n)| (normalize_dir_key(d, path_ci), (d.as_str(), n.as_str())))
        .collect();
    let head_member_dir_map: HashMap<String, usize> = head_rel_dirs
        .iter()
        .enumerate()
        .filter(|(_, d)| d.as_str() != ".")
        .map(|(i, d)| (normalize_dir_key(d, path_ci), i))
        .collect();
    let mut head_dirs_by_name: HashMap<&str, Vec<&str>> = HashMap::new();
    for (d, n) in head_rel_dirs.iter().zip(head_names.iter()) {
        head_dirs_by_name
            .entry(n.as_str())
            .or_default()
            .push(d.as_str());
    }
    let base_member_by_dir: HashMap<String, usize> = base_members
        .iter()
        .enumerate()
        .filter(|(_, b)| b.rel_dir != ".")
        .map(|(i, b)| (normalize_dir_key(&b.rel_dir, path_ci), i))
        .collect();

    let new_head_dirs: Vec<&str> = head_rel_dirs
        .iter()
        .map(String::as_str)
        .filter(|d| *d != "." && !base_member_by_dir.contains_key(&normalize_dir_key(d, path_ci)))
        .collect();
    if new_head_dirs.is_empty() || base_member_by_dir.is_empty() {
        return Ok(HashMap::new());
    }
    let new_head_dir_map: HashMap<String, usize> = new_head_dirs
        .iter()
        .enumerate()
        .map(|(i, &d)| (normalize_dir_key(d, path_ci), i))
        .collect();

    let strip_git_prefix = |git_path: &str| -> Option<String> {
        if ws_git_prefix.is_empty() {
            Some(git_path.to_owned())
        } else {
            git_path
                .strip_prefix(ws_git_prefix)
                .and_then(|r| r.strip_prefix('/'))
                .map(str::to_owned)
        }
    };

    // 1. Hash JS/TS files inside `new_head_dirs` FIRST so we never `stat()` or
    //    hash untouched base members on normal additive PRs. Prunes nested
    //    child workspace members so files stay attributed to their longest-
    //    prefix owning member, and does NOT exclude `dist/`/`build/` or
    //    `*.config.*` destination names (filtering applies to base sources only).
    const MIN_RELOCATION_SOURCE_BYTES: u64 = 24;
    const MAX_FILES_PER_NEW_MEMBER: usize = 10_000;
    const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_CRLF_READ_BYTES: u64 = MAX_FILE_BYTES + MAX_FILE_BYTES / 4;
    const MAX_TOTAL_BYTES_PER_MEMBER: u64 = 64 * 1024 * 1024;
    const MAX_CRLF_PROBE_BYTES_PER_MEMBER: u64 = 256 * 1024 * 1024;
    let use_sha256 = base_commit.len() == 64;

    let walk_and_hash_member_dir = |member_dir: &str| -> Vec<(String, String)> {
        let mut hashed: Vec<(String, String)> = Vec::new();
        let Some(safe_dir) = verified_no_symlink_subdir(canonical_root, member_dir) else {
            return hashed;
        };
        let mut stack: Vec<(PathBuf, String)> = vec![(safe_dir, member_dir.to_owned())];
        let mut files_hashed = 0usize;
        let mut bytes_hashed = 0u64;
        let mut crlf_probe_bytes = 0u64;
        'walk: while let Some((dir, cur_ws_rel)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut sorted_entries: Vec<std::fs::DirEntry> = entries.flatten().collect();
            sorted_entries.sort_by_key(|e| e.file_name());
            for entry in sorted_entries {
                if files_hashed >= MAX_FILES_PER_NEW_MEMBER
                    || bytes_hashed >= MAX_TOTAL_BYTES_PER_MEMBER
                {
                    break 'walk;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if matches!(name_str.as_ref(), "node_modules" | ".git" | ".lpm") {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = path.symlink_metadata() else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    let child_ws_rel = join_workspace_rel(&cur_ws_rel, &name_str);
                    if head_by_dir_norm.contains_key(&normalize_dir_key(&child_ws_rel, path_ci)) {
                        continue;
                    }
                    stack.push((path, child_ws_rel));
                    continue;
                }
                if !meta.is_file()
                    || meta.len() < MIN_RELOCATION_SOURCE_BYTES
                    || meta.len() > MAX_CRLF_READ_BYTES
                    || !is_js_ts_file_name(&name_str)
                {
                    continue;
                }
                let is_crlf_headroom_probe = meta.len() > MAX_FILE_BYTES;
                if is_crlf_headroom_probe && crlf_probe_bytes >= MAX_CRLF_PROBE_BYTES_PER_MEMBER {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                if is_crlf_headroom_probe {
                    crlf_probe_bytes = crlf_probe_bytes.saturating_add(bytes.len() as u64);
                }
                let file_ws_rel = join_workspace_rel(&cur_ws_rel, &name_str);
                let mut produced = false;
                if bytes.len() as u64 <= MAX_FILE_BYTES {
                    let oid = hash_git_blob_bytes(&bytes, use_sha256);
                    hashed.push((oid, file_ws_rel.clone()));
                    produced = true;
                }
                // Also record LF-normalized OID for CRLF checkouts (`i/lf w/crlf`),
                // including files whose CRLF expansion nudges disk length past `MAX_FILE_BYTES`.
                if let Some(lf_bytes) = normalize_crlf_to_lf(&bytes)
                    && lf_bytes.len() as u64 <= MAX_FILE_BYTES
                {
                    let lf_oid = hash_git_blob_bytes(&lf_bytes, use_sha256);
                    hashed.push((lf_oid, file_ws_rel));
                    produced = true;
                }
                if produced {
                    files_hashed += 1;
                    bytes_hashed = bytes_hashed.saturating_add(bytes.len() as u64);
                }
            }
        }
        hashed
    };

    let mut new_oid_to_hits: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for (new_idx, &new_dir) in new_head_dirs.iter().enumerate() {
        for (oid, ws_path) in walk_and_hash_member_dir(new_dir) {
            let hits = new_oid_to_hits.entry(oid).or_default();
            if !hits.iter().any(|(idx, _)| *idx == new_idx) {
                hits.push((new_idx, ws_path));
            }
        }
    }

    // 2. Single-pass `git ls-tree -r -l -z <base_commit>` (without per-member
    //    CLI pathspec args so Windows' 32 KiB command-line limit is never hit).
    //    Attributes every qualifying base source blob to its SINGLE longest-
    //    prefix owning base member in O(depth), tracks unique-owner counts
    //    across ALL primary + fallback JS/TS blobs, keeps a fallback list for
    //    members whose only JS/TS files sit in excluded dirs/configs, and
    //    fails closed if any blob reports a non-numeric size (e.g. `BAD` in a
    //    partial or corrupt clone).
    let ls_args: Vec<&str> = if ws_git_prefix.is_empty() {
        vec!["ls-tree", "-r", "-l", "-z", base_commit]
    } else {
        vec![
            "ls-tree",
            "-r",
            "-l",
            "-z",
            base_commit,
            "--",
            ws_git_prefix,
        ]
    };
    let ls_out = run_hardened_git_no_replace(git_toplevel, &ls_args)?;
    if !ls_out.status.success() {
        let stderr = String::from_utf8_lossy(&ls_out.stderr);
        return Err(LpmError::Workspace(format!(
            "failed to inspect baseline git tree `{base_commit}` for move detection (if this is a shallow or partial clone, fetch the baseline objects first): {}",
            stderr.trim()
        )));
    }

    let mut all_js_ts_oid_owners: HashMap<String, BlobOwner> = HashMap::new();
    let mut base_file_info: HashMap<String, (usize, String, u64)> = HashMap::new();
    let mut candidate_oid_matches: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    let mut fallback_base_blobs: Vec<Vec<(String, String, u64)>> =
        vec![Vec::new(); base_members.len()];
    let record_owner = |map: &mut HashMap<String, BlobOwner>, oid: &str, owner_idx: usize| {
        map.entry(oid.to_owned())
            .and_modify(|existing| {
                if let BlobOwner::Single(prev) = *existing
                    && prev != owner_idx
                {
                    *existing = BlobOwner::Multiple;
                }
            })
            .or_insert(BlobOwner::Single(owner_idx));
    };
    let register_base_blob =
        |owner_idx: usize,
         ws_path: String,
         oid: String,
         size: u64,
         candidate_oid_matches: &mut HashMap<String, Vec<(usize, String)>>,
         base_file_info: &mut HashMap<String, (usize, String, u64)>| {
            if new_oid_to_hits.contains_key(&oid) {
                candidate_oid_matches
                    .entry(oid.clone())
                    .or_default()
                    .push((owner_idx, ws_path.clone()));
            }
            base_file_info.insert(ws_path, (owner_idx, oid, size));
        };

    for rec in ls_out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let header = std::str::from_utf8(&rec[..tab_pos]).unwrap_or("");
        let path_str = std::str::from_utf8(&rec[tab_pos + 1..]).unwrap_or("");
        let mut hdr_parts = header.split_whitespace();
        let _mode = hdr_parts.next();
        let kind = hdr_parts.next().unwrap_or("");
        let oid = hdr_parts.next().unwrap_or("");
        let size_str = hdr_parts.next().unwrap_or("");
        if kind != "blob" || oid.is_empty() {
            continue;
        }
        let Some(ws_path) = strip_git_prefix(path_str) else {
            continue;
        };
        let Some(owner_idx) = find_longest_dir_owner(&base_member_by_dir, &ws_path, path_ci) else {
            continue;
        };
        let is_primary = is_base_relocation_source_file(&ws_path, &base_members[owner_idx].rel_dir);
        let is_fallback = !is_primary
            && is_base_relocation_fallback_file(&ws_path, &base_members[owner_idx].rel_dir);
        if !is_primary && !is_fallback {
            continue;
        }
        let size: u64 = size_str.parse().map_err(|_| {
            LpmError::Workspace(format!(
                "baseline git blob `{oid}` (`{ws_path}`) is missing or unreadable in `{base_commit}` (size `{size_str}`); fetch baseline blobs before running `--against`"
            ))
        })?;
        if size < MIN_RELOCATION_SOURCE_BYTES {
            continue;
        }
        record_owner(&mut all_js_ts_oid_owners, oid, owner_idx);
        if is_primary {
            register_base_blob(
                owner_idx,
                ws_path,
                oid.to_owned(),
                size,
                &mut candidate_oid_matches,
                &mut base_file_info,
            );
        } else {
            fallback_base_blobs[owner_idx].push((ws_path, oid.to_owned(), size));
        }
    }

    let mut base_unique_files_by_owner: Vec<Vec<(String, String, u64)>> =
        vec![Vec::new(); base_members.len()];
    for (ws_path, (owner_idx, oid, size)) in &base_file_info {
        if matches!(all_js_ts_oid_owners.get(oid), Some(BlobOwner::Single(o)) if o == owner_idx) {
            base_unique_files_by_owner[*owner_idx].push((ws_path.clone(), oid.clone(), *size));
        }
    }
    // Promote fallback blobs ONLY for base members that had zero primary
    // unique source files (e.g. a package whose sole file is `build/index.ts`
    // or `app.config.ts`), preserving cross-member uniqueness across ALL base
    // JS/TS blobs (`all_js_ts_oid_owners`) so shared boilerplate stays Multiple.
    let mut promoted_any_fallback = false;
    for (owner_idx, blobs) in fallback_base_blobs.into_iter().enumerate() {
        if base_unique_files_by_owner[owner_idx].is_empty() && !blobs.is_empty() {
            promoted_any_fallback = true;
            for (ws_path, oid, size) in blobs {
                register_base_blob(
                    owner_idx,
                    ws_path,
                    oid,
                    size,
                    &mut candidate_oid_matches,
                    &mut base_file_info,
                );
            }
        }
    }
    if promoted_any_fallback {
        for list in &mut base_unique_files_by_owner {
            list.clear();
        }
        for (ws_path, (owner_idx, oid, size)) in &base_file_info {
            if matches!(all_js_ts_oid_owners.get(oid), Some(BlobOwner::Single(o)) if o == owner_idx)
            {
                base_unique_files_by_owner[*owner_idx].push((ws_path.clone(), oid.clone(), *size));
            }
        }
    }

    // Cache on-disk OID only (no retained line sets -> O(files) tiny strings)
    // and verify modified files against their BASE git blob in one streaming
    // `git cat-file --batch` pass with O(1 single file) peak memory, memoizing
    // `(disk_ws_path, expected_oid) -> intact` across Step 4 and Step 5.
    #[derive(Clone)]
    enum OrigDiskState {
        Missing,
        Oversized(u64),
        Hashed { raw: String, lf: Option<String> },
    }
    impl OrigDiskState {
        fn matches_oid(&self, expected: &str) -> bool {
            matches!(
                self,
                OrigDiskState::Hashed { raw, lf }
                    if raw == expected || lf.as_deref() == Some(expected)
            )
        }
        fn oversized_survives(&self, base_size: u64) -> bool {
            matches!(
                self,
                OrigDiskState::Oversized(disk_len)
                    if base_size > MAX_FILE_BYTES
                        && disk_len.saturating_mul(3) >= base_size.saturating_mul(2)
            )
        }
    }
    let mut orig_oid_cache: HashMap<String, OrigDiskState> = HashMap::new();
    let get_orig_disk_state =
        |disk_ws_path: &str, cache: &mut HashMap<String, OrigDiskState>| -> OrigDiskState {
            if let Some(cached) = cache.get(disk_ws_path) {
                return cached.clone();
            }
            let state = match verified_no_symlink_file(canonical_root, disk_ws_path, u64::MAX) {
                None => OrigDiskState::Missing,
                Some(safe_file) => match safe_file.symlink_metadata() {
                    Ok(meta) if meta.len() > MAX_CRLF_READ_BYTES => {
                        OrigDiskState::Oversized(meta.len())
                    }
                    Ok(_) => match std::fs::read(&safe_file) {
                        Ok(bytes) => {
                            let raw = hash_git_blob_bytes(&bytes, use_sha256);
                            let lf = normalize_crlf_to_lf(&bytes)
                                .map(|b| hash_git_blob_bytes(&b, use_sha256));
                            OrigDiskState::Hashed { raw, lf }
                        }
                        Err(_) => OrigDiskState::Missing,
                    },
                    Err(_) => OrigDiskState::Missing,
                },
            };
            cache.insert(disk_ws_path.to_owned(), state.clone());
            state
        };

    let mut intact_result_cache: HashMap<(String, String), bool> = HashMap::new();
    let check_modified_paths_against_base = |requests: &[(String, String, String, u64)],
                                             cache: &mut HashMap<(String, String), bool>|
     -> Result<(), LpmError> {
        let mut batch: Vec<(&str, &str, &str)> = Vec::new();
        let mut seen_keys: HashSet<(&str, &str)> = HashSet::new();
        for (disk_ws_path, base_ws_path, expected_oid, base_size) in requests {
            let cache_key = (disk_ws_path.clone(), expected_oid.clone());
            if cache.contains_key(&cache_key)
                || !seen_keys.insert((disk_ws_path.as_str(), expected_oid.as_str()))
            {
                continue;
            }
            if *base_size > MAX_FILE_BYTES {
                // Base blob exceeds our streaming cap; treat as surviving only
                // if the file on disk retains at least 2/3 of `base_size`
                // (catching both tiny and padded-stub replacements without
                // reading the multi-megabyte blob).
                let survives = verified_no_symlink_file(canonical_root, disk_ws_path, u64::MAX)
                    .and_then(|p| p.symlink_metadata().ok())
                    .is_some_and(|meta| {
                        meta.len().saturating_mul(3) >= base_size.saturating_mul(2)
                    });
                cache.insert(cache_key, survives);
                continue;
            }
            batch.push((
                disk_ws_path.as_str(),
                base_ws_path.as_str(),
                expected_oid.as_str(),
            ));
        }
        if batch.is_empty() {
            return Ok(());
        }
        let oids: Vec<&str> = batch.iter().map(|(_, _, oid)| *oid).collect();
        let intact_flags = stream_git_blobs_batch(
            git_toplevel,
            &oids,
            MAX_FILE_BYTES,
            |slot_idx, base_bytes| {
                let (disk_ws_path, base_ws_path, _) = batch[slot_idx];
                let Some(safe_file) =
                    verified_no_symlink_file(canonical_root, disk_ws_path, MAX_CRLF_READ_BYTES)
                else {
                    return false;
                };
                let Ok(cur_bytes) = std::fs::read(&safe_file) else {
                    return false;
                };
                source_retains_two_thirds_of(&cur_bytes, disk_ws_path, base_bytes, base_ws_path)
            },
        )?;
        for ((disk_ws_path, base_ws_path, expected_oid), maybe_intact) in
            batch.into_iter().zip(intact_flags)
        {
            let intact = maybe_intact.ok_or_else(|| {
                    LpmError::Workspace(format!(
                        "baseline git blob `{expected_oid}` (`{base_ws_path}`) is unavailable in `{base_commit}`"
                    ))
                })?;
            cache.insert((disk_ws_path.to_owned(), expected_oid.to_owned()), intact);
        }
        Ok(())
    };

    // Track moved base source paths to DIFFERENTLY-NAMED new head members per
    // `(base_member_idx, new_head_dir_idx)`.
    let mut moved_files_by_pair: HashMap<(usize, usize), HashSet<String>> = HashMap::new();
    // Exact-OID preserved files inside new same-name successor members.
    let mut same_name_exact_preserved_by_owner: HashMap<usize, HashSet<String>> = HashMap::new();
    // Candidate `(owner_idx, new_idx, orig_ws_path, expected_oid, base_size)`
    // entries whose original file still exists on disk with a modified OID;
    // verified against their base blob in one streaming batch after Step 4.
    let mut deferred_modified_copy_candidates: Vec<(usize, usize, String, String, u64)> =
        Vec::new();

    // 3. Evaluate exact blob matches. Only touches disk for OIDs that ALREADY
    //    matched a new head member, verifying no ancestor symlinks and checking
    //    the current content hash at the original path.
    for (oid, base_hits) in candidate_oid_matches {
        let Some(BlobOwner::Single(single_owner)) = all_js_ts_oid_owners.get(&oid).copied() else {
            continue;
        };
        let Some(target_hits) = new_oid_to_hits.get(&oid) else {
            continue;
        };
        for (owner_idx, orig_ws_path) in base_hits {
            if owner_idx != single_owner {
                continue;
            }
            let bm = &base_members[owner_idx];
            let bm_norm = normalize_dir_key(&bm.rel_dir, path_ci);
            let bm_still_has_dir = head_by_dir_norm.contains_key(&bm_norm);
            let base_size = base_file_info
                .get(&orig_ws_path)
                .map_or(0, |(_, _, sz)| *sz);
            let disk_state = if bm_still_has_dir {
                get_orig_disk_state(&orig_ws_path, &mut orig_oid_cache)
            } else {
                OrigDiskState::Missing
            };
            for (new_idx, _) in target_hits {
                let dest_norm = normalize_dir_key(new_head_dirs[*new_idx], path_ci);
                let dest_keeps_name = head_by_dir_norm
                    .get(&dest_norm)
                    .is_some_and(|(_, name)| *name == bm.name.as_str());
                if dest_keeps_name {
                    same_name_exact_preserved_by_owner
                        .entry(owner_idx)
                        .or_default()
                        .insert(orig_ws_path.clone());
                    continue;
                }
                if disk_state.matches_oid(&oid) || disk_state.oversized_survives(base_size) {
                    continue;
                }
                match &disk_state {
                    OrigDiskState::Hashed { .. } => {
                        deferred_modified_copy_candidates.push((
                            owner_idx,
                            *new_idx,
                            orig_ws_path.clone(),
                            oid.clone(),
                            base_size,
                        ));
                    }
                    OrigDiskState::Missing | OrigDiskState::Oversized(_) => {
                        moved_files_by_pair
                            .entry((owner_idx, *new_idx))
                            .or_default()
                            .insert(orig_ws_path.clone());
                    }
                }
            }
        }
    }

    // 4. Pure tree-to-tree (`git diff-tree -r -M -C -l10000 <base> HEAD`) AND
    //    (when the git index differs from HEAD) index-only
    //    (`git diff-index --cached -r -M -C -l10000 <base>`) rename and
    //    modified-source copy detection catch committed/staged moved+edited
    //    JS/TS source files (including in-place stub overwrites with edited
    //    copies) without reading the working tree or invoking `.git/config`
    //    `filter.<name>.clean`.
    let has_glob_meta = ws_git_prefix
        .bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'\\'));
    let literal_prefix_pathspec =
        (!ws_git_prefix.is_empty()).then(|| format!(":(literal){ws_git_prefix}"));
    let js_ts_pathspecs: Vec<String> = if has_glob_meta {
        vec![format!(":(literal){ws_git_prefix}")]
    } else {
        const EXTS: [&str; 8] = ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];
        EXTS.iter()
            .map(|ext| {
                if ws_git_prefix.is_empty() {
                    format!(":(icase,glob)**/*.{ext}")
                } else {
                    format!(":(icase,glob){ws_git_prefix}/**/*.{ext}")
                }
            })
            .collect()
    };

    let mut diff_tree_args: Vec<&str> = vec![
        "diff-tree",
        "-r",
        "-M",
        "-C",
        "-l10000",
        "--name-status",
        "--diff-filter=RC",
        "-z",
        base_commit,
        "HEAD",
        "--",
    ];
    for ps in &js_ts_pathspecs {
        diff_tree_args.push(ps.as_str());
    }

    // Skip the second `diff-index --cached` pass when the index is identical
    // to `HEAD` (the common case in CI and clean commits).
    let mut index_check_args: Vec<&str> = vec!["diff-index", "--cached", "--quiet", "HEAD", "--"];
    if let Some(ref lit) = literal_prefix_pathspec {
        index_check_args.push(lit.as_str());
    }
    let index_matches_head = run_hardened_git_no_replace(git_toplevel, &index_check_args)
        .is_ok_and(|out| out.status.code() == Some(0));

    let mut diff_runs: Vec<Vec<&str>> = vec![diff_tree_args];
    if !index_matches_head {
        let mut diff_index_args: Vec<&str> = vec![
            "diff-index",
            "--cached",
            "-r",
            "-M",
            "-C",
            "-l10000",
            "--name-status",
            "--diff-filter=RC",
            "-z",
            base_commit,
            "--",
        ];
        for ps in &js_ts_pathspecs {
            diff_index_args.push(ps.as_str());
        }
        diff_runs.push(diff_index_args);
    }

    let mut in_member_renamed_by_owner: HashMap<usize, HashMap<String, Vec<String>>> =
        HashMap::new();
    let mut same_name_renamed_by_owner: HashMap<usize, HashMap<String, Vec<String>>> =
        HashMap::new();

    for args in diff_runs {
        let out = run_hardened_git_no_replace(git_toplevel, &args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            // Allow a genuinely unborn `HEAD` (orphan branch with no commit
            // yet) to skip `diff-tree <base> HEAD` and rely on `diff-index --cached`.
            if args[0] == "diff-tree" && is_git_head_unborn(git_toplevel)? {
                continue;
            }
            return Err(LpmError::Workspace(format!(
                "failed to run `git {}` against `{base_commit}` for move detection (if this is a partial clone, fetch the baseline blobs first): {}",
                args[0],
                stderr.trim()
            )));
        }
        if stderr.contains("exhaustive rename detection was skipped")
            || stderr.contains("inexact rename detection was skipped")
        {
            return Err(LpmError::Workspace(format!(
                "`git {}` skipped rename/copy detection against `{base_commit}` because the change exceeded the 10,000-file pairwise limit; narrow the diff or split the commit before running `--against`: {}",
                args[0],
                stderr.trim()
            )));
        }
        let mut fields = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
        while let Some(status_bytes) = fields.next() {
            let status = std::str::from_utf8(status_bytes).unwrap_or("");
            let is_copy = status.starts_with('C');
            if !status.starts_with('R') && !is_copy {
                continue;
            }
            let (Some(old_b), Some(new_b)) = (fields.next(), fields.next()) else {
                break;
            };
            let (Ok(old_git), Ok(new_git)) =
                (std::str::from_utf8(old_b), std::str::from_utf8(new_b))
            else {
                continue;
            };
            let (Some(old_ws), Some(new_ws)) =
                (strip_git_prefix(old_git), strip_git_prefix(new_git))
            else {
                continue;
            };
            if !is_js_ts_file_name(&new_ws) {
                continue;
            }
            let Some((owner_idx, old_oid, base_size)) = base_file_info.get(&old_ws) else {
                continue;
            };
            if !matches!(all_js_ts_oid_owners.get(old_oid), Some(BlobOwner::Single(o)) if o == owner_idx)
            {
                continue;
            }
            // Attribute `new_ws` to its longest-prefix owning member across ALL
            // head members first so an existing nested child member never falls
            // through to a newly added parent member.
            let Some(longest_head_idx) =
                find_longest_dir_owner(&head_member_dir_map, &new_ws, path_ci)
            else {
                continue;
            };
            let longest_head_dir = head_rel_dirs[longest_head_idx].as_str();
            let longest_head_norm = normalize_dir_key(longest_head_dir, path_ci);
            let bm = &base_members[*owner_idx];
            if longest_head_norm == normalize_dir_key(&bm.rel_dir, path_ci) {
                let targets = in_member_renamed_by_owner
                    .entry(*owner_idx)
                    .or_default()
                    .entry(old_ws)
                    .or_default();
                if !targets.contains(&new_ws) {
                    targets.push(new_ws);
                }
                continue;
            }
            if head_by_dir_norm
                .get(&longest_head_norm)
                .is_some_and(|(_, name)| *name == bm.name.as_str())
            {
                let targets = same_name_renamed_by_owner
                    .entry(*owner_idx)
                    .or_default()
                    .entry(old_ws)
                    .or_default();
                if !targets.contains(&new_ws) {
                    targets.push(new_ws);
                }
                continue;
            }
            let Some(&new_idx) = new_head_dir_map.get(&longest_head_norm) else {
                continue;
            };
            if is_copy {
                let disk_state = get_orig_disk_state(&old_ws, &mut orig_oid_cache);
                if disk_state.matches_oid(old_oid) || disk_state.oversized_survives(*base_size) {
                    continue;
                }
                match disk_state {
                    OrigDiskState::Hashed { .. } => {
                        deferred_modified_copy_candidates.push((
                            *owner_idx,
                            new_idx,
                            old_ws,
                            old_oid.clone(),
                            *base_size,
                        ));
                        continue;
                    }
                    OrigDiskState::Missing | OrigDiskState::Oversized(_) => {}
                }
            }
            moved_files_by_pair
                .entry((*owner_idx, new_idx))
                .or_default()
                .insert(old_ws);
        }
    }

    if !deferred_modified_copy_candidates.is_empty() {
        let reqs: Vec<(String, String, String, u64)> = deferred_modified_copy_candidates
            .iter()
            .map(|(_, _, ws_path, oid, sz)| (ws_path.clone(), ws_path.clone(), oid.clone(), *sz))
            .collect();
        check_modified_paths_against_base(&reqs, &mut intact_result_cache)?;
        for (owner_idx, new_idx, orig_ws_path, oid, _) in deferred_modified_copy_candidates {
            if !intact_result_cache
                .get(&(orig_ws_path.clone(), oid))
                .copied()
                .unwrap_or(false)
            {
                moved_files_by_pair
                    .entry((owner_idx, new_idx))
                    .or_default()
                    .insert(orig_ws_path);
            }
        }
    }

    // 5. Classify relocated members across ALL contributing differently-named
    //    destinations, verifying on-disk intactness of remaining originals,
    //    in-member renames, and same-name successor files in one shared
    //    streaming batch.
    let mut pairs_by_owner: HashMap<usize, Vec<(usize, HashSet<String>)>> = HashMap::new();
    for ((owner_idx, new_idx), moved_paths) in moved_files_by_pair {
        if !moved_paths.is_empty() {
            pairs_by_owner
                .entry(owner_idx)
                .or_default()
                .push((new_idx, moved_paths));
        }
    }
    let mut owner_indices: Vec<usize> = pairs_by_owner.keys().copied().collect();
    owner_indices.sort_unstable();

    struct PendingHollowOwner {
        owner_idx: usize,
        renamed_dests: Vec<usize>,
        total_unique: usize,
        surviving_intact: usize,
        /// Each entry is `(expected_oid, candidate_disk_paths)` for one base
        /// file; it counts as surviving iff any candidate path is intact.
        modified_groups: Vec<(String, Vec<String>)>,
    }
    let mut pending_hollow_owners: Vec<PendingHollowOwner> = Vec::new();
    let mut hollow_batch_reqs: Vec<(String, String, String, u64)> = Vec::new();
    let mut existing_sibling_oid_cache: HashMap<String, HashSet<String>> = HashMap::new();

    let mut matched: HashMap<String, Vec<BaseMemberRecord>> = HashMap::new();
    for owner_idx in owner_indices {
        let Some(mut dests) = pairs_by_owner.remove(&owner_idx) else {
            continue;
        };
        dests.sort_by_key(|(new_idx, _)| *new_idx);
        let bm = &base_members[owner_idx];
        let total_unique = base_unique_files_by_owner[owner_idx].len().max(1);

        let mut renamed_dests: Vec<usize> = Vec::new();
        let mut renamed_moved_union: HashSet<&str> = HashSet::new();
        for (new_idx, moved_paths) in &dests {
            renamed_dests.push(*new_idx);
            for p in moved_paths {
                renamed_moved_union.insert(p.as_str());
            }
        }
        if renamed_dests.is_empty() {
            continue;
        }

        let union_strict_majority = renamed_moved_union.len().saturating_mul(2) > total_unique;
        let bm_norm = normalize_dir_key(&bm.rel_dir, path_ci);
        let immediate_qualifies = match head_by_dir_norm.get(&bm_norm) {
            None => {
                if let Some(same_name_dirs) = head_dirs_by_name.get(bm.name.as_str()) {
                    if union_strict_majority {
                        true
                    } else {
                        // On-demand hash existing sibling directories holding
                        // `bm.name` so overwriting existing paths (where git
                        // emits `D` + `M` instead of `R`/`C`) still credits
                        // byte-identical preserved files.
                        let mut existing_oids: HashSet<&str> = HashSet::new();
                        for &same_dir in same_name_dirs {
                            let same_norm = normalize_dir_key(same_dir, path_ci);
                            if !new_head_dir_map.contains_key(&same_norm) {
                                existing_sibling_oid_cache
                                    .entry(same_norm.clone())
                                    .or_insert_with(|| {
                                        walk_and_hash_member_dir(same_dir)
                                            .into_iter()
                                            .map(|(oid, _)| oid)
                                            .collect()
                                    });
                            }
                        }
                        for &same_dir in same_name_dirs {
                            let same_norm = normalize_dir_key(same_dir, path_ci);
                            if let Some(set) = existing_sibling_oid_cache.get(&same_norm) {
                                for oid in set {
                                    existing_oids.insert(oid.as_str());
                                }
                            }
                        }

                        let exact_pres = same_name_exact_preserved_by_owner.get(&owner_idx);
                        let rename_pres = same_name_renamed_by_owner.get(&owner_idx);
                        let mut surviving_intact = 0usize;
                        let mut modified_groups: Vec<(String, Vec<String>)> = Vec::new();
                        for (ws_path, expected_oid, base_size) in
                            &base_unique_files_by_owner[owner_idx]
                        {
                            if renamed_moved_union.contains(ws_path.as_str()) {
                                continue;
                            }
                            if exact_pres.is_some_and(|set| set.contains(ws_path.as_str()))
                                || existing_oids.contains(expected_oid.as_str())
                            {
                                surviving_intact += 1;
                                continue;
                            }
                            if let Some(cand_paths) =
                                rename_pres.and_then(|map| map.get(ws_path.as_str()))
                            {
                                let mut already_intact = false;
                                let mut to_check: Vec<String> = Vec::new();
                                for new_ws in cand_paths {
                                    let disk_state =
                                        get_orig_disk_state(new_ws, &mut orig_oid_cache);
                                    if disk_state.matches_oid(expected_oid)
                                        || disk_state.oversized_survives(*base_size)
                                    {
                                        already_intact = true;
                                        break;
                                    }
                                    match disk_state {
                                        OrigDiskState::Hashed { .. } => {
                                            hollow_batch_reqs.push((
                                                new_ws.clone(),
                                                ws_path.clone(),
                                                expected_oid.clone(),
                                                *base_size,
                                            ));
                                            to_check.push(new_ws.clone());
                                        }
                                        OrigDiskState::Missing | OrigDiskState::Oversized(_) => {}
                                    }
                                }
                                if already_intact {
                                    surviving_intact += 1;
                                } else if !to_check.is_empty() {
                                    modified_groups.push((expected_oid.clone(), to_check));
                                }
                            }
                        }
                        pending_hollow_owners.push(PendingHollowOwner {
                            owner_idx,
                            renamed_dests: renamed_dests.clone(),
                            total_unique,
                            surviving_intact,
                            modified_groups,
                        });
                        false
                    }
                } else {
                    true
                }
            }
            Some(&(_, head_name)) if head_name != bm.name => true,
            Some(_) => {
                if union_strict_majority {
                    true
                } else {
                    let in_member_renames = in_member_renamed_by_owner.get(&owner_idx);
                    let mut surviving_intact = 0usize;
                    let mut modified_groups: Vec<(String, Vec<String>)> = Vec::new();
                    for (ws_path, expected_oid, base_size) in &base_unique_files_by_owner[owner_idx]
                    {
                        if renamed_moved_union.contains(ws_path.as_str()) {
                            continue;
                        }
                        let mut already_intact = false;
                        let mut to_check: Vec<String> = Vec::new();
                        if let Some(cand_paths) =
                            in_member_renames.and_then(|map| map.get(ws_path.as_str()))
                        {
                            for new_ws in cand_paths {
                                let disk_state = get_orig_disk_state(new_ws, &mut orig_oid_cache);
                                if disk_state.matches_oid(expected_oid)
                                    || disk_state.oversized_survives(*base_size)
                                {
                                    already_intact = true;
                                    break;
                                }
                                match disk_state {
                                    OrigDiskState::Hashed { .. } => {
                                        hollow_batch_reqs.push((
                                            new_ws.clone(),
                                            ws_path.clone(),
                                            expected_oid.clone(),
                                            *base_size,
                                        ));
                                        to_check.push(new_ws.clone());
                                    }
                                    OrigDiskState::Missing | OrigDiskState::Oversized(_) => {}
                                }
                            }
                        }
                        if !already_intact {
                            let disk_state = get_orig_disk_state(ws_path, &mut orig_oid_cache);
                            if disk_state.matches_oid(expected_oid)
                                || disk_state.oversized_survives(*base_size)
                            {
                                already_intact = true;
                            } else {
                                match disk_state {
                                    OrigDiskState::Hashed { .. } => {
                                        hollow_batch_reqs.push((
                                            ws_path.clone(),
                                            ws_path.clone(),
                                            expected_oid.clone(),
                                            *base_size,
                                        ));
                                        to_check.push(ws_path.clone());
                                    }
                                    OrigDiskState::Missing | OrigDiskState::Oversized(_) => {}
                                }
                            }
                        }
                        if already_intact {
                            surviving_intact += 1;
                        } else if !to_check.is_empty() {
                            modified_groups.push((expected_oid.clone(), to_check));
                        }
                    }
                    pending_hollow_owners.push(PendingHollowOwner {
                        owner_idx,
                        renamed_dests: renamed_dests.clone(),
                        total_unique,
                        surviving_intact,
                        modified_groups,
                    });
                    false
                }
            }
        };
        if immediate_qualifies {
            for new_idx in renamed_dests {
                let entry = matched
                    .entry(new_head_dirs[new_idx].to_owned())
                    .or_default();
                if !entry.iter().any(|existing| existing.rel_dir == bm.rel_dir) {
                    entry.push(bm.clone());
                }
            }
        }
    }

    if !pending_hollow_owners.is_empty() {
        if !hollow_batch_reqs.is_empty() {
            check_modified_paths_against_base(&hollow_batch_reqs, &mut intact_result_cache)?;
        }
        for pending in pending_hollow_owners {
            let mut surviving = pending.surviving_intact;
            for (expected_oid, cand_paths) in pending.modified_groups {
                if cand_paths.into_iter().any(|disk_ws_path| {
                    intact_result_cache
                        .get(&(disk_ws_path, expected_oid.clone()))
                        .copied()
                        .unwrap_or(false)
                }) {
                    surviving += 1;
                }
            }
            if pending
                .total_unique
                .saturating_sub(surviving)
                .saturating_mul(2)
                > pending.total_unique
            {
                let bm = &base_members[pending.owner_idx];
                for new_idx in pending.renamed_dests {
                    let entry = matched
                        .entry(new_head_dirs[new_idx].to_owned())
                        .or_default();
                    if !entry.iter().any(|existing| existing.rel_dir == bm.rel_dir) {
                        entry.push(bm.clone());
                    }
                }
            }
        }
    }

    Ok(matched)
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

fn build_hardened_git_no_replace_cmd(cwd: &Path, args: &[&str]) -> std::process::Command {
    let mut full_args = Vec::with_capacity(args.len() + 26);
    full_args.push("--no-optional-locks");
    full_args.push("--no-replace-objects");
    for proto_cfg in [
        "protocol.allow=never",
        "protocol.file.allow=never",
        "protocol.ext.allow=never",
        "protocol.ssh.allow=never",
        "protocol.git.allow=never",
        "protocol.http.allow=never",
        "protocol.https.allow=never",
        "core.sshCommand=false",
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.attributesFile=/dev/null",
        "core.warnAmbiguousRefs=true",
    ] {
        full_args.push("-c");
        full_args.push(proto_cfg);
    }
    full_args.extend_from_slice(args);
    let mut cmd = lpm_common::project_git::hardened_git_command(cwd, &full_args);
    // Block promisor lazy fetches (so `.git/config` `uploadpack`/`sshCommand`
    // can never be invoked on partial clones), while preserving git's real
    // repository-ownership (`safe.directory`) check against foreign-owned repos.
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd
}

fn file_looks_like_git_ref(path: &Path) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > 1024 {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let trimmed = text.trim();
    if trimmed.starts_with("ref:") {
        return true;
    }
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    (first_tok.len() == 40 || first_tok.len() == 64)
        && first_tok.bytes().all(|b| b.is_ascii_hexdigit())
}

fn run_hardened_git_no_replace(
    cwd: &Path,
    args: &[&str],
) -> Result<std::process::Output, LpmError> {
    let mut cmd = build_hardened_git_no_replace_cmd(cwd, args);
    cmd.stdin(Stdio::null());
    cmd.output()
        .map_err(|error| LpmError::Workspace(format!("failed to invoke `git`: {error}")))
}

fn load_baseline_snapshot(
    canonical_workspace_root: &Path,
    base_ref: &str,
) -> Result<BaselineSnapshot, LpmError> {
    validate_git_ref_for_against(base_ref)?;

    let toplevel_out =
        run_hardened_git_no_replace(canonical_workspace_root, &["rev-parse", "--show-toplevel"])?;
    if !toplevel_out.status.success() {
        let stderr = String::from_utf8_lossy(&toplevel_out.stderr);
        let detail = stderr.trim();
        return Err(LpmError::Workspace(if detail.is_empty() {
            format!(
                "`--against {base_ref}` requires a git repository containing {}",
                canonical_workspace_root.display()
            )
        } else {
            format!(
                "`--against {base_ref}` failed to inspect git repository at {}: {detail}",
                canonical_workspace_root.display()
            )
        }));
    }
    let toplevel = PathBuf::from(String::from_utf8_lossy(&toplevel_out.stdout).trim());
    let canonical_top = toplevel.canonicalize().unwrap_or(toplevel);

    let commit_spec = format!("{base_ref}^{{commit}}");
    let commit_out =
        run_hardened_git_no_replace(&canonical_top, &["rev-parse", "--verify", &commit_spec])?;
    if !commit_out.status.success() {
        let stderr = String::from_utf8_lossy(&commit_out.stderr);
        return Err(LpmError::Workspace(format!(
            "cannot resolve `--against {base_ref}` to a git commit: {}",
            stderr.trim()
        )));
    }
    let commit_stderr = String::from_utf8_lossy(&commit_out.stderr);
    if commit_stderr.contains("is ambiguous") {
        return Err(LpmError::Workspace(format!(
            "`--against {base_ref}` is ambiguous across multiple git refs: {}",
            commit_stderr.trim()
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

    // Guard against ambiguous or shadowed refs across ALL 6 git ref lookup
    // namespaces (`.git/<x>`, `refs/<x>`, `refs/tags/<x>`, `refs/heads/<x>`,
    // `refs/remotes/<x>`, `refs/remotes/<x>/HEAD`). Rejects:
    // - absent fully-qualified `refs/...` that git falls back to resolving ambiguously
    // - `git tag origin/main HEAD` / `git branch origin/main HEAD` (or case-variant
    //   `ORIGIN/MAIN` on APFS/Windows) shadowing `refs/remotes/origin/main`
    // - branch + tag sharing a hex prefix or a hex-named ref shadowing an existing
    //   object OID even when the resolved commit happens to share that prefix.
    let ref_stem = base_ref
        .split(['^', '~'])
        .next()
        .unwrap_or(base_ref)
        .split("@{")
        .next()
        .unwrap_or(base_ref);
    let ref_suffix = &base_ref[ref_stem.len()..];
    let ref_ci = cfg!(any(target_os = "macos", target_os = "windows"));
    let is_explicit_refs_stem = ref_stem.starts_with("refs/")
        || (ref_ci
            && ref_stem
                .as_bytes()
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"refs/")));
    if !ref_stem.is_empty() {
        let shadow_full_refs = [
            format!("refs/heads/{ref_stem}"),
            format!("refs/tags/{ref_stem}"),
            format!("refs/remotes/{ref_stem}"),
            format!("refs/{ref_stem}"),
            format!("refs/remotes/{ref_stem}/HEAD"),
        ];
        let candidate_full_refs: Vec<String> = if is_explicit_refs_stem {
            let mut v = Vec::with_capacity(6);
            v.push(ref_stem.to_owned());
            v.extend(shadow_full_refs.iter().cloned());
            v
        } else {
            shadow_full_refs.to_vec()
        };
        let out = if ref_ci {
            // Enumerate refs once on case-insensitive filesystems so case-variant
            // shadows (`ORIGIN/MAIN`, `EB6786B`, `REFS/heads/main`) are caught
            // deterministically.
            run_hardened_git_no_replace(&canonical_top, &["for-each-ref", "--format=%(refname)"])?
        } else {
            let mut for_each_args = vec!["for-each-ref", "--format=%(refname)", "--"];
            for cand in &candidate_full_refs {
                for_each_args.push(cand.as_str());
            }
            run_hardened_git_no_replace(&canonical_top, &for_each_args)?
        };
        if !out.status.success() {
            return Err(LpmError::Workspace(format!(
                "failed to verify git refs for `--against {base_ref}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let mut matched_refs: BTreeSet<String> = BTreeSet::new();
        let mut matched_exact_refs: BTreeSet<String> = BTreeSet::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if is_explicit_refs_stem {
                let exact_match = if ref_ci {
                    ref_stem.eq_ignore_ascii_case(trimmed)
                } else {
                    ref_stem == trimmed
                };
                if exact_match {
                    matched_exact_refs.insert(trimmed.to_owned());
                }
            }
            let matches_cand = candidate_full_refs.iter().any(|c| {
                if ref_ci {
                    c.eq_ignore_ascii_case(trimmed)
                } else {
                    c == trimmed
                }
            });
            if matches_cand {
                matched_refs.insert(trimmed.to_owned());
            }
        }
        if is_explicit_refs_stem {
            if matched_exact_refs.is_empty() {
                return Err(LpmError::Workspace(format!(
                    "`--against {base_ref}` did not match exact git ref `{ref_stem}`"
                )));
            }
            if matched_refs.len() > 1 || matched_exact_refs.len() > 1 {
                let list: Vec<&str> = matched_refs.iter().map(String::as_str).collect();
                return Err(LpmError::Workspace(format!(
                    "`--against {base_ref}` is ambiguous across multiple git refs ({})",
                    list.join(", ")
                )));
            }
            // Verify that the exact enumerated ref resolves to the SAME commit
            // OID as `base_ref` (blocks packed mixed-case `refs/heads/Feature`
            // paired with a shadowing `refs/heads/refs/heads/feature`).
            let exact_ref = matched_exact_refs
                .iter()
                .next()
                .expect("non-empty exact ref");
            let verify_spec = format!("{exact_ref}{ref_suffix}^{{commit}}");
            let verify_out = run_hardened_git_no_replace(
                &canonical_top,
                &["rev-parse", "--verify", &verify_spec],
            )?;
            let verified_oid = String::from_utf8_lossy(&verify_out.stdout)
                .trim()
                .to_string();
            if !verify_out.status.success() || verified_oid != base_commit {
                return Err(LpmError::Workspace(format!(
                    "`--against {base_ref}` resolved to `{base_commit}` instead of exact git ref `{exact_ref}`"
                )));
            }
        } else {
            // Check root pseudorefs inside BOTH `--git-dir` AND `--git-common-dir`
            // (so linked worktrees also see common pseudorefs, while non-ref files
            // like `.git/config` or `.git/index` are ignored).
            if !ref_stem.contains("..")
                && let Ok(gd_out) = run_hardened_git_no_replace(
                    &canonical_top,
                    &["rev-parse", "--git-dir", "--git-common-dir"],
                )
                && gd_out.status.success()
            {
                let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
                for gd_line in String::from_utf8_lossy(&gd_out.stdout).lines() {
                    let gd_raw = gd_line.trim();
                    if gd_raw.is_empty() {
                        continue;
                    }
                    let git_dir = if Path::new(gd_raw).is_absolute() {
                        PathBuf::from(gd_raw)
                    } else {
                        canonical_top.join(gd_raw)
                    };
                    let canon_gd = git_dir.canonicalize().unwrap_or(git_dir);
                    if seen_dirs.insert(canon_gd.clone())
                        && file_looks_like_git_ref(&canon_gd.join(ref_stem))
                    {
                        matched_refs.insert(format!(".git/{ref_stem}"));
                    }
                }
            }
            if matched_refs.len() > 1 {
                let list: Vec<&str> = matched_refs.iter().map(String::as_str).collect();
                return Err(LpmError::Workspace(format!(
                    "`--against {base_ref}` is ambiguous across multiple git refs ({}); pass an unambiguous full ref or commit OID",
                    list.join(", ")
                )));
            }
            let is_hex_stem = (4..=64).contains(&ref_stem.len())
                && ref_stem.bytes().all(|b| b.is_ascii_hexdigit());
            if is_hex_stem {
                if !matched_refs.is_empty() {
                    let is_full_oid = ref_stem.len() == 40 || ref_stem.len() == 64;
                    let shadows_real_oid = if is_full_oid {
                        true
                    } else {
                        let disambig_arg = format!("--disambiguate={ref_stem}");
                        run_hardened_git_no_replace(&canonical_top, &["rev-parse", &disambig_arg])
                            .map_or(true, |out| out.status.success() && !out.stdout.is_empty())
                    };
                    if shadows_real_oid {
                        return Err(LpmError::Workspace(format!(
                            "`--against {base_ref}` is shadowed by git ref `{}` while matching an object OID",
                            matched_refs.iter().next().map_or("", String::as_str)
                        )));
                    }
                } else if ref_stem == base_ref
                    && !base_commit
                        .to_ascii_lowercase()
                        .starts_with(&ref_stem.to_ascii_lowercase())
                {
                    let is_annotated_tag_oid =
                        run_hardened_git_no_replace(&canonical_top, &["cat-file", "-t", ref_stem])
                            .is_ok_and(|out| {
                                out.status.success()
                                    && String::from_utf8_lossy(&out.stdout).trim() == "tag"
                            });
                    if !is_annotated_tag_oid {
                        return Err(LpmError::Workspace(format!(
                            "`--against {base_ref}` resolved to commit {base_commit} instead of a commit matching `{base_ref}`"
                        )));
                    }
                }
            }
        }
    }

    let ws_git_prefix = canonical_workspace_root
        .strip_prefix(&canonical_top)
        .map_err(|_| {
            LpmError::Workspace(format!(
                "workspace root {} is outside git repository {}",
                canonical_workspace_root.display(),
                canonical_top.display()
            ))
        })?;
    let ws_git_prefix_posix = to_posix_rel_path(ws_git_prefix);
    let lpm_toml_git_rel = if ws_git_prefix_posix.is_empty() {
        "lpm.toml".to_string()
    } else {
        format!("{ws_git_prefix_posix}/lpm.toml")
    };

    let (base_lpm_toml_present, config) = match read_git_blob_capped(
        &canonical_top,
        &base_commit,
        &lpm_toml_git_rel,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )? {
        Some(content) => {
            let label = PathBuf::from(format!("{base_ref}:{lpm_toml_git_rel}"));
            let parsed = parse_project_config_str(&content, &label)?;
            (true, Some(parsed))
        }
        None => (false, None),
    };

    // Only enumerate base workspace members when base policy defines boundary
    // rules (avoids `ls-tree -r` + `cat-file --batch` when only singletons or
    // circular-dep rules exist).
    let base_has_boundaries = config
        .as_ref()
        .and_then(|c| c.workspace.as_ref())
        .and_then(|w| w.boundaries.as_ref())
        .is_some_and(|b| !b.is_empty());
    let base_members = if base_has_boundaries {
        discover_base_workspace_members(&canonical_top, &base_commit, &ws_git_prefix_posix)?
    } else {
        Vec::new()
    };

    Ok(BaselineSnapshot {
        summary: AgainstSummary {
            base_ref: base_ref.to_owned(),
            base_commit,
            base_lpm_toml_present,
        },
        config,
        lpm_toml_git_rel,
        git_toplevel: canonical_top,
        ws_git_prefix: ws_git_prefix_posix,
        base_members,
    })
}

fn read_git_blob_capped(
    canonical_top: &Path,
    commit_oid: &str,
    rel_unix: &str,
    max_bytes: u64,
) -> Result<Option<String>, LpmError> {
    let ls_out = run_hardened_git_no_replace(
        canonical_top,
        &["ls-tree", "-z", commit_oid, "--", rel_unix],
    )?;
    if !ls_out.status.success() {
        let stderr = String::from_utf8_lossy(&ls_out.stderr);
        return Err(LpmError::Workspace(format!(
            "failed to inspect `{commit_oid}:{rel_unix}` via git: {}",
            stderr.trim()
        )));
    }
    if ls_out.stdout.is_empty() {
        return Ok(None);
    }

    let records: Vec<&[u8]> = ls_out
        .stdout
        .split(|&b| b == 0)
        .filter(|r| !r.is_empty())
        .collect();
    if records.len() != 1 {
        return Err(LpmError::Workspace(format!(
            "unexpected git ls-tree record count ({}) for `{commit_oid}:{rel_unix}`",
            records.len()
        )));
    }
    let mut tab_split = records[0].splitn(2, |&b| b == b'\t');
    let header = tab_split.next().unwrap_or(&[]);
    let path_bytes = tab_split.next().unwrap_or(&[]);
    let entry_path = std::str::from_utf8(path_bytes).map_err(|_| {
        LpmError::Workspace(format!(
            "non-UTF-8 git ls-tree path for `{commit_oid}:{rel_unix}`"
        ))
    })?;
    if entry_path != rel_unix {
        return Err(LpmError::Workspace(format!(
            "git ls-tree returned unexpected path `{entry_path}` instead of `{rel_unix}`"
        )));
    }

    let header_str = std::str::from_utf8(header).map_err(|_| {
        LpmError::Workspace(format!(
            "unexpected non-UTF-8 git ls-tree header for `{commit_oid}:{rel_unix}`"
        ))
    })?;
    // Format of `ls-tree -z`: `<mode> <type> <oid>`
    let parts: Vec<&str> = header_str.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(LpmError::Workspace(format!(
            "unexpected git ls-tree output for `{commit_oid}:{rel_unix}`"
        )));
    }
    let (mode, obj_type, oid) = (parts[0], parts[1], parts[2]);
    if obj_type != "blob" || !matches!(mode, "100644" | "100755") {
        return Err(LpmError::Workspace(format!(
            "baseline `{commit_oid}:{rel_unix}` is not a regular file blob (mode {mode}, type {obj_type})"
        )));
    }
    if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LpmError::Workspace(format!(
            "unexpected git blob OID for `{commit_oid}:{rel_unix}`"
        )));
    }

    // Size-check via `cat-file --batch-check` (detects missing blobs in partial
    // clones cleanly instead of reporting `invalid blob size 'BAD'`).
    let check_bytes =
        run_git_cat_file_batch(canonical_top, &["cat-file", "--batch-check"], &[oid])?;
    let check_line = std::str::from_utf8(&check_bytes)
        .map_err(|_| {
            LpmError::Workspace(format!(
                "non-UTF-8 git cat-file --batch-check output for `{commit_oid}:{rel_unix}`"
            ))
        })?
        .trim();
    let check_cols: Vec<&str> = check_line.split_whitespace().collect();
    if check_cols.len() != 3 || check_cols[1] != "blob" {
        return Err(LpmError::Workspace(format!(
            "baseline blob `{commit_oid}:{rel_unix}` ({oid}) is missing from the local git object store (`{check_line}`); fetch the baseline commit blobs before running `--against`"
        )));
    }
    let size_bytes: u64 = check_cols[2].parse().map_err(|_| {
        LpmError::Workspace(format!(
            "invalid blob size `{}` for baseline `{commit_oid}:{rel_unix}`",
            check_cols[2]
        ))
    })?;
    if size_bytes > max_bytes {
        return Err(LpmError::Workspace(format!(
            "baseline `{commit_oid}:{rel_unix}` exceeds the {max_bytes}-byte config size cap"
        )));
    }

    let blob_out = run_hardened_git_no_replace(canonical_top, &["cat-file", "blob", oid])?;
    if !blob_out.status.success() {
        return Err(LpmError::Workspace(format!(
            "failed to read baseline blob `{commit_oid}:{rel_unix}`"
        )));
    }
    if blob_out.stdout.len() as u64 > max_bytes {
        return Err(LpmError::Workspace(format!(
            "baseline `{commit_oid}:{rel_unix}` exceeds the {max_bytes}-byte config size cap"
        )));
    }
    let content = String::from_utf8(blob_out.stdout).map_err(|_| {
        LpmError::Workspace(format!(
            "baseline `{commit_oid}:{rel_unix}` is not valid UTF-8"
        ))
    })?;
    Ok(Some(content))
}

/// Discover workspace member directories and package names at `base_commit` so
/// `--against` detects member eviction (`!packages/core`), directory moves, and
/// package renames. Combines BOTH `package.json` `workspaces` and
/// `pnpm-workspace.yaml` with `lpm_workspace::WorkspaceMemberMatcher` (exact
/// glob parity with live discovery), lists paths without `-l` (blobless-clone
/// safe), and size-checks + reads ONLY the matched `package.json` OIDs via
/// deadlock-free `git cat-file --batch-check` / `--batch`.
fn discover_base_workspace_members(
    canonical_top: &Path,
    commit_oid: &str,
    ws_prefix: &str,
) -> Result<Vec<BaseMemberRecord>, LpmError> {
    let join_prefix = |rel: &str| {
        if ws_prefix.is_empty() {
            rel.to_owned()
        } else {
            format!("{ws_prefix}/{rel}")
        }
    };

    let mut patterns: Vec<String> = Vec::new();
    // Union both `package.json` `workspaces` AND `pnpm-workspace.yaml` `packages`
    // in exact parity with `lpm_workspace::discovery::workspace_member_globs`.
    if let Some(pkg_text) = read_git_blob_capped(
        canonical_top,
        commit_oid,
        &join_prefix("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )? && let Ok(val) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&pkg_text))
    {
        let arr = val.get("workspaces").and_then(|w| {
            w.as_array()
                .or_else(|| w.get("packages").and_then(|p| p.as_array()))
        });
        if let Some(items) = arr {
            for item in items {
                if let Some(s) = item.as_str() {
                    patterns.push(s.to_owned());
                }
            }
        }
    }
    if let Some(yaml) = read_git_blob_capped(
        canonical_top,
        commit_oid,
        &join_prefix("pnpm-workspace.yaml"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )? && let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(&yaml)
        && let Some(pkgs) = val.get("packages").and_then(serde_yaml::Value::as_sequence)
    {
        for p in pkgs {
            if let Some(s) = p.as_str()
                && !patterns.iter().any(|existing| existing == s)
            {
                patterns.push(s.to_owned());
            }
        }
    }
    if patterns.is_empty() {
        return Ok(Vec::new());
    }

    let matcher = lpm_workspace::WorkspaceMemberMatcher::from_patterns(canonical_top, &patterns)
        .map_err(|error| {
            LpmError::Workspace(format!(
                "failed to compile baseline workspace globs at `{commit_oid}`: {error}"
            ))
        })?;

    // List tree entries WITHOUT `-l` so blobless partial clones never fetch
    // unrelated source blobs just to compute sizes.
    let tree_spec = if ws_prefix.is_empty() {
        commit_oid.to_owned()
    } else {
        format!("{commit_oid}:{ws_prefix}")
    };
    let ls_out = run_hardened_git_no_replace(canonical_top, &["ls-tree", "-r", "-z", &tree_spec])?;
    if !ls_out.status.success() {
        let stderr = String::from_utf8_lossy(&ls_out.stderr);
        return Err(LpmError::Workspace(format!(
            "failed to list baseline workspace members at `{commit_oid}`: {}",
            stderr.trim()
        )));
    }

    let mut matched_pkg_jsons: Vec<(String, String)> = Vec::new();
    for record in ls_out.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.splitn(2, |&b| b == b'\t');
        let Some(header) = parts.next() else { continue };
        let Some(path_bytes) = parts.next() else {
            continue;
        };
        let Ok(rel_path) = std::str::from_utf8(path_bytes) else {
            continue;
        };
        // Live workspace discovery never treats workspace root `.` as a member.
        let Some(rel_dir) = rel_path.strip_suffix("/package.json") else {
            continue;
        };
        if !matcher.matches_relative_dir(rel_dir) {
            continue;
        }
        let Ok(header_str) = std::str::from_utf8(header) else {
            continue;
        };
        // Format of `ls-tree -r -z`: `<mode> <type> <oid>`
        let cols: Vec<&str> = header_str.split_whitespace().collect();
        if cols.len() == 3
            && cols[1] == "blob"
            && matches!(cols[0], "100644" | "100755")
            && !cols[2].is_empty()
            && cols[2].bytes().all(|b| b.is_ascii_hexdigit())
        {
            matched_pkg_jsons.push((rel_dir.to_owned(), cols[2].to_owned()));
        }
    }

    if matched_pkg_jsons.is_empty() {
        return Ok(Vec::new());
    }

    // Size-check ONLY the matched `package.json` OIDs before streaming their
    // contents (prevents oversized blobs, enforces a 64 MiB aggregate budget,
    // fails closed on missing or oversized baseline manifests, and avoids
    // fetching unrelated blobs in partial clones).
    const BASE_MANIFESTS_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    let raw_oids: Vec<&str> = matched_pkg_jsons
        .iter()
        .map(|(_, oid)| oid.as_str())
        .collect();
    let checked_bytes =
        run_git_cat_file_batch(canonical_top, &["cat-file", "--batch-check"], &raw_oids)?;
    let checked_str = std::str::from_utf8(&checked_bytes).map_err(|_| {
        LpmError::Workspace("non-UTF-8 output from `git cat-file --batch-check`".to_string())
    })?;
    let checked_lines: Vec<&str> = checked_str.lines().collect();
    if checked_lines.len() != matched_pkg_jsons.len() {
        return Err(LpmError::Workspace(format!(
            "`git cat-file --batch-check` returned {} record(s) for {} baseline manifests",
            checked_lines.len(),
            matched_pkg_jsons.len()
        )));
    }
    let mut verified_entries: Vec<(String, String)> = Vec::with_capacity(matched_pkg_jsons.len());
    let mut aggregate_bytes = 0u64;
    for ((rel_dir, oid), line) in matched_pkg_jsons.into_iter().zip(checked_lines) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() == 3 && cols[1] == "blob" {
            let size = cols[2].parse::<u64>().map_err(|_| {
                LpmError::Workspace(format!(
                    "invalid blob size `{}` for baseline `{rel_dir}/package.json`",
                    cols[2]
                ))
            })?;
            if size > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
                return Err(LpmError::Workspace(format!(
                    "baseline member manifest `{rel_dir}/package.json` ({size} bytes) exceeds the {}-byte config size cap",
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
                )));
            }
            aggregate_bytes = aggregate_bytes.saturating_add(size);
            if aggregate_bytes > BASE_MANIFESTS_MAX_TOTAL_BYTES {
                return Err(LpmError::Workspace(format!(
                    "baseline workspace manifests exceed the {BASE_MANIFESTS_MAX_TOTAL_BYTES}-byte aggregate size cap"
                )));
            }
            verified_entries.push((rel_dir, oid));
        } else {
            return Err(LpmError::Workspace(format!(
                "baseline member manifest `{rel_dir}/package.json` ({oid}) is unavailable in local git object store (`{line}`)"
            )));
        }
    }

    if verified_entries.is_empty() {
        return Ok(Vec::new());
    }

    let oids: Vec<&str> = verified_entries
        .iter()
        .map(|(_, oid)| oid.as_str())
        .collect();
    let parsed_names = stream_parse_git_manifest_names(
        canonical_top,
        &oids,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;

    let mut out = Vec::with_capacity(verified_entries.len());
    for ((rel_dir, _), maybe_name) in verified_entries.into_iter().zip(parsed_names) {
        let name = maybe_name.unwrap_or_else(|| rel_dir.clone());
        out.push(BaseMemberRecord { rel_dir, name });
    }
    out.sort_by(|a, b| a.rel_dir.cmp(&b.rel_dir));
    Ok(out)
}

fn stream_parse_git_manifest_names(
    canonical_top: &Path,
    oids: &[&str],
    max_bytes_per_blob: u64,
) -> Result<Vec<Option<String>>, LpmError> {
    #[derive(serde::Deserialize)]
    struct MinimalManifestName {
        name: Option<String>,
    }

    let results = stream_git_blobs_batch(
        canonical_top,
        oids,
        max_bytes_per_blob,
        |_slot_idx, body_buf| {
            std::str::from_utf8(body_buf)
                .ok()
                .and_then(|text| {
                    serde_json::from_str::<MinimalManifestName>(lpm_common::strip_utf8_bom_str(
                        text,
                    ))
                    .ok()
                })
                .and_then(|m| m.name)
        },
    )?;
    Ok(results.into_iter().map(Option::flatten).collect())
}

fn stream_git_blobs_batch<T, F>(
    canonical_top: &Path,
    oids: &[&str],
    max_bytes_per_blob: u64,
    mut on_blob: F,
) -> Result<Vec<Option<T>>, LpmError>
where
    F: FnMut(usize, &[u8]) -> T,
{
    use std::io::{BufRead as _, BufReader, Read as _};

    let mut cmd = build_hardened_git_no_replace_cmd(canonical_top, &["cat-file", "--batch"]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|error| LpmError::Workspace(format!("failed to spawn `git cat-file`: {error}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stdin".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stdout".to_string()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stderr".to_string()))?;

    let mut input = Vec::with_capacity(oids.len() * 42);
    for oid in oids {
        input.extend_from_slice(oid.as_bytes());
        input.push(b'\n');
    }

    // Stream-parse each record directly off stdout using a single reusable
    // scratch buffer so peak memory is O(largest single blob).
    let (write_res, parse_res, err_res) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<()> {
            stdin.write_all(&input)?;
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });
        let err_reader = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stderr.read_to_end(&mut buf)?;
            Ok(buf)
        });
        let parse_res = (|| -> Result<Vec<Option<T>>, LpmError> {
            let mut reader = BufReader::new(stdout);
            let mut header_line = String::new();
            let mut body_buf: Vec<u8> = Vec::new();
            let mut items = Vec::with_capacity(oids.len());
            for slot_idx in 0..oids.len() {
                header_line.clear();
                let read_n = reader.read_line(&mut header_line).map_err(|error| {
                    LpmError::Workspace(format!("failed reading `git cat-file --batch`: {error}"))
                })?;
                if read_n == 0 {
                    items.push(None);
                    break;
                }
                let parts: Vec<&str> = header_line.split_whitespace().collect();
                if parts.len() == 3 && parts[1] == "blob" {
                    let size: usize = parts[2].parse().map_err(|_| {
                        LpmError::Workspace(format!(
                            "invalid blob size `{}` in `git cat-file --batch`",
                            parts[2]
                        ))
                    })?;
                    if size as u64 > max_bytes_per_blob {
                        return Err(LpmError::Workspace(format!(
                            "baseline git blob ({size} bytes) exceeded the {max_bytes_per_blob}-byte cap"
                        )));
                    }
                    body_buf.resize(size, 0);
                    reader.read_exact(&mut body_buf).map_err(|error| {
                        LpmError::Workspace(format!(
                            "truncated blob in `git cat-file --batch`: {error}"
                        ))
                    })?;
                    // Consume the trailing `\n` separator emitted by `cat-file --batch`.
                    let mut nl = [0u8; 1];
                    let _ = reader.read_exact(&mut nl);
                    items.push(Some(on_blob(slot_idx, &body_buf)));
                } else {
                    items.push(None);
                }
            }
            while items.len() < oids.len() {
                items.push(None);
            }
            Ok(items)
        })();
        let write_res = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git cat-file stdin writer panicked")));
        let err_res = err_reader
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git cat-file stderr reader panicked")));
        (write_res, parse_res, err_res)
    });

    let status = child.wait().map_err(|error| {
        LpmError::Workspace(format!("failed waiting on `git cat-file --batch`: {error}"))
    })?;
    let parsed_items = parse_res?;
    let stderr_bytes = err_res.unwrap_or_default();
    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        return Err(LpmError::Workspace(format!(
            "`git cat-file --batch` failed: {}",
            stderr_text.trim()
        )));
    }
    write_res.map_err(|error| {
        LpmError::Workspace(format!(
            "failed writing to `git cat-file --batch` stdin: {error}"
        ))
    })?;
    Ok(parsed_items)
}

fn run_git_cat_file_batch(
    canonical_top: &Path,
    args: &[&str],
    oids: &[&str],
) -> Result<Vec<u8>, LpmError> {
    let mut cmd = build_hardened_git_no_replace_cmd(canonical_top, args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|error| LpmError::Workspace(format!("failed to spawn `git cat-file`: {error}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stdin".to_string()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stdout".to_string()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| LpmError::Workspace("failed to open `git cat-file` stderr".to_string()))?;

    let mut input = Vec::with_capacity(oids.len() * 42);
    for oid in oids {
        input.extend_from_slice(oid.as_bytes());
        input.push(b'\n');
    }

    // Write stdin and drain stdout + stderr concurrently so large workspaces
    // (thousands of member manifests) can never deadlock on OS pipe buffers.
    let (write_res, out_res, err_res) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<()> {
            stdin.write_all(&input)?;
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });
        let err_reader = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut stderr, &mut buf)?;
            Ok(buf)
        });
        let mut out_buf = Vec::new();
        let out_res = std::io::Read::read_to_end(&mut stdout, &mut out_buf).map(|_| out_buf);
        let write_res = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git cat-file stdin writer panicked")));
        let err_res = err_reader
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git cat-file stderr reader panicked")));
        (write_res, out_res, err_res)
    });

    let status = child.wait().map_err(|error| {
        LpmError::Workspace(format!(
            "failed waiting on `git {}`: {error}",
            args.join(" ")
        ))
    })?;
    let stderr_bytes = err_res.unwrap_or_default();
    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        return Err(LpmError::Workspace(format!(
            "`git {}` failed: {}",
            args.join(" "),
            stderr_text.trim()
        )));
    }
    write_res.map_err(|error| {
        LpmError::Workspace(format!(
            "failed writing to `git {}` stdin: {error}",
            args.join(" ")
        ))
    })?;
    out_res.map_err(|error| {
        LpmError::Workspace(format!(
            "failed reading `git {}` stdout: {error}",
            args.join(" ")
        ))
    })
}

fn shell_quote_path(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

// ─── Shared Path Helpers ───────────────────────────────────────────

fn to_posix_rel_path(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn relative_posix_path(workspace_root: &Path, path: &Path) -> String {
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let rel = canonical_path
        .strip_prefix(workspace_root)
        .or_else(|_| path.strip_prefix(workspace_root))
        .unwrap_or(path);
    let rendered = to_posix_rel_path(rel);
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
    for warning in &report.warnings {
        install_ui::warn_untrusted(warning);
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
    use std::process::Command;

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
    fn boundaries_catch_manifest_bare_relative_subpath_reexport_symlink_and_nested_pkg_bypass() {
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
        std::fs::create_dir_all(core.join("src/bypass")).unwrap();
        std::fs::write(
            core.join("package.json"),
            r##"{
                "name": "@acme/core",
                "version": "1.0.0",
                "dependencies": {
                    "@acme/ui": "workspace:*",
                    "aliased-web": "workspace:../../apps/web"
                },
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
const dyn = () => import(`aliased-web`);
"##,
        )
        .unwrap();
        // Nested non-member `package.json` must NOT hide violations in governance mode.
        std::fs::write(core.join("src/bypass/package.json"), r#"{"type":"module"}"#).unwrap();
        std::fs::write(
            core.join("src/bypass/sneaky.ts"),
            "export { leak } from '../../../../apps/web/src/leak';\n",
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
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/src/bypass/sneaky.ts"),
            "nested non-member package.json must not hide boundary violations"
        );
    }

    #[test]
    fn against_base_catches_policy_tampering_workspace_eviction_and_git_replace() {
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
        lpm_lockfile::Lockfile::new()
            .write_all(&root.join("lpm.lock"))
            .unwrap();

        git(root, &["add", "."]);
        git(root, &["commit", "-m", "baseline"]);

        // 1. Even with `lpm.toml` UNTOUCHED, evicting `packages/core` from
        //    root `workspaces` must be flagged as `policy_tampering` AND its
        //    violation must still be caught!
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"tamper-ws","private":true,"workspaces":["packages/*","!packages/core","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "import { app } from '../../../apps/web/src/index';\nexport const ok = app;\n",
        )
        .unwrap();
        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let eviction_report = evaluate_workspace_check(&ws, Some("HEAD")).unwrap();
        assert!(!eviction_report.success);
        assert_eq!(eviction_report.error_code, Some("policy_tampering"));
        assert!(
            eviction_report
                .policy_tampering
                .iter()
                .any(|f| f.code == "governed_member_removed_or_renamed"),
            "{:#?}",
            eviction_report.policy_tampering
        );
        assert!(
            !eviction_report.boundary_violations.is_empty(),
            "evicted base member must still be scanned under check(H, P_base)"
        );

        // 2. Restore package.json, then weaken lpm.toml + attempt `git replace`
        //    against the baseline blob. `--no-replace-objects` must defeat it.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"tamper-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            "[workspace.rules]\nsingletons = []\nno-circular-workspace-deps = \"warn\"\n",
        )
        .unwrap();
        let base_blob = String::from_utf8(
            Command::new("git")
                .args(["-C", root.to_str().unwrap(), "rev-parse", "HEAD:lpm.toml"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let weak_blob = String::from_utf8(
            Command::new("git")
                .args([
                    "-C",
                    root.to_str().unwrap(),
                    "hash-object",
                    "-w",
                    "lpm.toml",
                ])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        git(root, &["replace", base_blob.trim(), weak_blob.trim()]);

        let ws2 = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws2, Some("HEAD")).unwrap();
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
    fn singletons_key_on_canonical_peer_edges_avoiding_bfs_path_false_alarms() {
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
singletons = ["react", "@emotion/react", "scheduler"]
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/a")).unwrap();
        std::fs::write(
            root.join("apps/a/package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","dependencies":{"react":"^18.0.0","@emotion/react":"^11.14.0","scheduler":"0.25.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/b")).unwrap();
        std::fs::write(
            root.join("apps/b/package.json"),
            r#"{"name":"@acme/b","version":"1.0.0","dependencies":{"react":"^19.0.0","@emotion/react":"^11.14.0","scheduler":"0.25.0"}}"#,
        )
        .unwrap();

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
        let sri_s = format!(
            "sha512-{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [4u8; 64])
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
        // Same version, same source, ZERO peers, DIFFERENT instance_ids (BFS paths)
        // -> MUST PASS (no false peer_context split!).
        let sched_a_id = lpm_common::PackageInstanceId::derive(
            "scheduler",
            "0.25.0",
            "registry+https://registry.npmjs.org",
            "apps/a/scheduler@0.25.0",
        );
        let sched_b_id = lpm_common::PackageInstanceId::derive(
            "scheduler",
            "0.25.0",
            "registry+https://registry.npmjs.org",
            "apps/b/react-dom/scheduler@0.25.0",
        );
        // Same version, same source, SAME instance_id, DIFFERENT peer_edges
        // -> MUST FAIL with `peer_context` split!
        let shared_emo_id = lpm_common::PackageInstanceId::derive(
            "@emotion/react",
            "11.14.0",
            "registry+https://registry.npmjs.org",
            "root/@emotion/react@11.14.0",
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
        let sched_a = lpm_lockfile::LockedPackage {
            name: "scheduler".to_string(),
            version: "0.25.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_s.clone()),
            instance_id: Some(sched_a_id),
            ..Default::default()
        };
        let sched_b = lpm_lockfile::LockedPackage {
            name: "scheduler".to_string(),
            version: "0.25.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_s),
            instance_id: Some(sched_b_id),
            ..Default::default()
        };
        let mut emo_1 = lpm_lockfile::LockedPackage {
            name: "@emotion/react".to_string(),
            version: "11.14.0".to_string(),
            source: src_url.clone(),
            integrity: Some(sri_c.clone()),
            instance_id: Some(shared_emo_id),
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
            instance_id: Some(shared_emo_id),
            ..Default::default()
        };
        emo_2
            .peer_edges
            .push(lpm_common::PeerEdge::registry("react", "react", "19.0.0"));
        emo_2.peer_targets.insert("react".to_string(), react_19_id);

        let mut imp_a = lpm_lockfile::Lockfile::new();
        imp_a.add_package(react_18);
        imp_a.add_package(emo_1);
        imp_a.add_package(sched_a);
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
                instance_id: Some(shared_emo_id),
                package: "@emotion/react".to_string(),
                version: "11.14.0".to_string(),
                source: src_url.clone(),
            },
        );
        imp_a.root_resolutions.insert(
            "scheduler".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(sched_a_id),
                package: "scheduler".to_string(),
                version: "0.25.0".to_string(),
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
                ("scheduler".to_string(), "0.25.0".to_string()),
            ]);

        let mut imp_b = lpm_lockfile::Lockfile::new();
        imp_b.add_package(react_19);
        imp_b.add_package(emo_2);
        imp_b.add_package(sched_b);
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
                instance_id: Some(shared_emo_id),
                package: "@emotion/react".to_string(),
                version: "11.14.0".to_string(),
                source: src_url.clone(),
            },
        );
        imp_b.root_resolutions.insert(
            "scheduler".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(sched_b_id),
                package: "scheduler".to_string(),
                version: "0.25.0".to_string(),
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
                ("scheduler".to_string(), "0.25.0".to_string()),
            ]);

        lockfile.replace_importer("apps/a", imp_a).unwrap();
        lockfile.replace_importer("apps/b", imp_b).unwrap();
        lockfile.write_all(&root.join("lpm.lock")).unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        // `scheduler` MUST NOT be flagged despite differing `instance_id`s!
        assert!(
            !report
                .singleton_violations
                .iter()
                .any(|v| v.package == "scheduler"),
            "different BFS-path instance_ids without peer splits must not fail: {:#?}",
            report.singleton_violations
        );
        let react_v = report
            .singleton_violations
            .iter()
            .find(|v| v.package == "react")
            .unwrap();
        assert_eq!(react_v.split_kinds, vec!["version"]);
        assert!(react_v.remediation.contains("19.0.0"));

        let emo_v = report
            .singleton_violations
            .iter()
            .find(|v| v.package == "@emotion/react")
            .unwrap();
        assert_eq!(emo_v.split_kinds, vec!["peer_context"]);
        assert_eq!(emo_v.instances.len(), 2);
    }

    #[test]
    fn boundaries_catch_symlinks_tsconfig_paths_bridges_aliases_subpaths_and_scrub_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"hardened-boundaries-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*", "axios", "lodash/fp", "@acme/ui/internal/*"]
"#,
        )
        .unwrap();

        let core = root.join("packages/core");
        std::fs::create_dir_all(core.join("src")).unwrap();
        std::fs::create_dir_all(core.join("build")).unwrap();
        std::fs::create_dir_all(core.join(".internal")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("tools")).unwrap();

        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.ts"),
            "export const secret = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();

        // Credential-bearing URL spec + external npm alias + unbuilt file: subdir
        std::fs::write(
            core.join("package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "dependencies": {
                    "http-client": "npm:axios@^1.0.0",
                    "axios": "https://user:supersecret@evil.test/pkg.tgz?token=leak123",
                    "unbuilt-web": "file:../../apps/web/dist"
                }
            }"#,
        )
        .unwrap();
        // Catch-all tsconfig path must NOT hide `@acme/web`.
        std::fs::write(
            core.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@acme/web":["./src/noop.ts"]}}}"#,
        )
        .unwrap();
        std::fs::write(core.join("src/noop.ts"), "export const noop = 0;\n").unwrap();
        std::fs::write(
            core.join("build/bridge.ts"),
            "export { secret } from '../../../apps/web/src/secret';\n",
        )
        .unwrap();
        std::fs::write(
            core.join(".internal/hidden.ts"),
            "export { secret } from '../../../apps/web/src/secret';\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            // Ancestor symlink inside governed member pointing to workspace root
            std::os::unix::fs::symlink("../../..", core.join("src/ws")).unwrap();
            // Symlink outside governed member pointing into denied member
            std::os::unix::fs::symlink("../apps/web/src", root.join("tools/websrc")).unwrap();
        }

        std::fs::write(
            core.join("src/index.ts"),
            r#"
import { secret as s1 } from "@acme/web";
import { secret as s2 } from "./ws/apps/web/src/secret";
import { secret as s3 } from "../../../tools/websrc/secret";
import { secret as s4 } from "../build/bridge";
import fp from "lodash/fp";
import internalUi from "@acme/ui/internal/secret";
import httpClient from "http-client";
export const all = [s1, s2, s3, s4, fp, internalUi, httpClient];
"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);

        // Credentials MUST be scrubbed from every diagnostic.
        let json_str = serde_json::to_string(&report).unwrap();
        assert!(
            !json_str.contains("supersecret") && !json_str.contains("leak123"),
            "credentials leaked into boundary diagnostics: {json_str}"
        );

        // Verify each bypass vector produced a violation.
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.specifier == "@acme/web"),
            "tsconfig paths must not shadow @acme/web: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.specifier == "lodash/fp"),
            "external subpath deny lodash/fp must fire: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.specifier == "@acme/ui/internal/secret"),
            "member package-name subpath deny must fire: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.specifier == "http-client" && v.target == "axios"),
            "external npm: alias must fire on AST import: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/build/bridge.ts"),
            "imported bridge inside root build/ must be checked: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/.internal/hidden.ts"),
            "root dot-directory .internal/ must be scanned in governance mode: {:#?}",
            report.boundary_violations
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.edge_class == "manifest" && v.specifier.starts_with("unbuilt-web@")),
            "unbuilt file: subdir must be caught lexically: {:#?}",
            report.boundary_violations
        );
        #[cfg(unix)]
        {
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.specifier == "./ws/apps/web/src/secret"),
                "ancestor symlink inside member must be caught: {:#?}",
                report.boundary_violations
            );
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.specifier == "../../../tools/websrc/secret"),
                "external directory symlink must be caught: {:#?}",
                report.boundary_violations
            );
        }
    }

    #[test]
    fn against_base_catches_overlapping_rule_rename_mixed_globs_and_allows_clean_delete_and_date_tags()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/legacy/src")).unwrap();

        // Mixed package.json + pnpm-workspace.yaml workspace globs.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"mixed-ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - 'apps/*'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["some-external-pkg"]

[[workspace.boundaries]]
from = "zcore"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"zcore","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const ok = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/leak.ts"),
            "export const leak = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/legacy/package.json"),
            r#"{"name":"@acme/legacy","version":"1.0.0"}"#,
        )
        .unwrap();

        git(root, &["init", "-b", "main"]);
        git(root, &["add", "."]);
        git(root, &["commit", "-m", "base"]);
        // Legitimate hex-looking date tag (must NOT be rejected as ambiguous).
        git(root, &["tag", "20261201"]);

        // 1. Cleanly deleting `apps/legacy` must NOT trigger policy_tampering,
        //    and `--against 20261201` must succeed cleanly.
        std::fs::remove_dir_all(root.join("apps/legacy")).unwrap();
        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let del_report = evaluate_workspace_check(&ws, Some("20261201")).unwrap();
        assert!(
            del_report.success && del_report.policy_tampering.is_empty(),
            "deleting a package dir and using a hex-looking date tag must pass: {del_report:#?}"
        );

        // 2. Renaming `zcore` -> `zcore-renamed` while `packages/*` still matches
        //    must STILL trigger `governed_member_removed_or_renamed` AND catch the
        //    violation under base policy `from = "zcore"`.
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"zcore-renamed","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "import { leak } from '../../../apps/web/src/leak';\nexport const v = leak;\n",
        )
        .unwrap();
        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let rename_report = evaluate_workspace_check(&ws, Some("HEAD")).unwrap();
        assert_eq!(rename_report.error_code, Some("policy_tampering"));
        assert!(
            rename_report
                .policy_tampering
                .iter()
                .any(|t| t.code == "governed_member_removed_or_renamed"),
            "overlapping rule rename must be caught: {rename_report:#?}"
        );
        assert!(
            !rename_report.boundary_violations.is_empty(),
            "renamed member must still be checked against base name: {rename_report:#?}"
        );

        // 3. Evicting `packages/core` from `package.json` while `pnpm-workspace.yaml`
        //    is present must be caught because baseline discovery merges BOTH sources.
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"zcore","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"mixed-ws","private":true,"workspaces":["packages/*","!packages/core"]}"#,
        )
        .unwrap();
        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let evict_report = evaluate_workspace_check(&ws, Some("HEAD")).unwrap();
        assert_eq!(evict_report.error_code, Some("policy_tampering"));
        assert!(
            evict_report
                .policy_tampering
                .iter()
                .any(|t| t.code == "governed_member_removed_or_renamed"),
            "mixed pnpm+npm member eviction must be caught: {evict_report:#?}"
        );
    }

    #[test]
    fn singletons_detect_empty_importers_and_preserve_same_host_registry_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"stale-ws","private":true,"workspaces":["apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            "[workspace.rules]\nsingletons = [\"react\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/a/package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","dependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();
        // Empty v17 lockfile with zero importers MUST fail closed as `stale_lockfile`.
        let empty = lpm_lockfile::Lockfile::new();
        empty.write_all(&root.join("lpm.lock")).unwrap();
        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        assert!(
            report
                .singleton_violations
                .iter()
                .any(|v| v.split_kinds.contains(&"stale_lockfile")),
            "empty importers lockfile must fail closed as stale_lockfile: {report:#?}"
        );

        // Distinct registries on the same host keep distinct source identities
        // while scrubbing credentials and hashing query strings so secrets never
        // leak and distinct query parameters (`?build=1` vs `?build=2`) stay distinct.
        let scrubbed_a =
            scrub_url_credentials_preserving_path("https://user:pw@repo.test/team-a/?tok=1");
        let scrubbed_a2 =
            scrub_url_credentials_preserving_path("https://user:pw@repo.test/team-a/?tok=2");
        let scrubbed_b = scrub_url_credentials_preserving_path("https://repo.test/team-b/");
        assert_ne!(scrubbed_a, scrubbed_b);
        assert_ne!(scrubbed_a, scrubbed_a2);
        assert!(
            scrubbed_a.starts_with("https://repo.test/team-a?q=")
                && !scrubbed_a.contains("pw")
                && !scrubbed_a.contains("tok=1"),
            "unexpected scrubbed URL: {scrubbed_a}"
        );
        assert_eq!(scrubbed_b, "https://repo.test/team-b");

        // Git commit fragments stay distinct after credential scrubbing.
        let git_a = scrub_url_credentials_preserving_path(
            "git+https://user:secret@github.com/acme/lib.git#1111111",
        );
        let git_b =
            scrub_url_credentials_preserving_path("git+https://github.com/acme/lib.git#2222222");
        assert_eq!(git_a, "git+https://github.com/acme/lib.git#1111111");
        assert_eq!(git_b, "git+https://github.com/acme/lib.git#2222222");
        assert_ne!(git_a, git_b);
    }

    #[test]
    fn against_catches_git_mv_relocating_governed_member_and_ignores_leftover_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/old/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"mv-ws","private":true,"workspaces":["packages/*","apps/*","libs/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            "[[workspace.boundaries]]\nfrom = \"packages/*\"\ndeny = [\"apps/*\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const ok = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/old/package.json"),
            r#"{"name":"@acme/old","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/old/src/index.ts"),
            "export const old = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.ts"),
            "export const secret = 42;\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Delete `packages/old` cleanly, leaving only untracked `node_modules/`.
        std::fs::remove_dir_all(root.join("packages/old")).unwrap();
        std::fs::create_dir_all(root.join("packages/old/node_modules/foo")).unwrap();
        std::fs::write(root.join("packages/old/node_modules/foo/index.js"), "").unwrap();

        let ws_after_del = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let del_report = evaluate_workspace_check(&ws_after_del, Some(&base_sha)).unwrap();
        assert!(
            del_report.success && del_report.policy_tampering.is_empty(),
            "cleanly deleted member with leftover node_modules must not false-positive: {del_report:#?}"
        );

        // 2. Relocate `packages/core` -> `libs/core` keeping `@acme/core` and add a forbidden import.
        std::fs::create_dir_all(root.join("libs")).unwrap();
        std::fs::rename(root.join("packages/core"), root.join("libs/core")).unwrap();
        std::fs::write(
            root.join("libs/core/src/index.ts"),
            "import { secret } from '../../../apps/web/src/secret';\nexport const leaked = secret;\n",
        )
        .unwrap();

        let ws_after_mv = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let mv_report = evaluate_workspace_check(&ws_after_mv, Some(&base_sha)).unwrap();
        assert!(!mv_report.success);
        assert!(
            mv_report
                .policy_tampering
                .iter()
                .any(|t| t.code == "governed_member_removed_or_renamed"),
            "relocating governed member out of base glob must trigger tampering: {mv_report:#?}"
        );
        assert!(
            !mv_report.boundary_violations.is_empty(),
            "base boundary rule must still catch violations on relocated member: {mv_report:#?}"
        );
    }

    #[test]
    fn boundaries_enforce_external_alias_precedence_node_modules_subpaths_and_skipped_bridges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/.cache")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/build")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/node_modules/lodash")).unwrap();
        std::fs::create_dir_all(root.join("packages/evil/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"bnd-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*", "lodash/fp", "evil-external"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/evil/package.json"),
            r#"{"name":"evil","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/evil/src/index.ts"),
            "export const e = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/secret.ts"), "export const s = 1;\n").unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "exports": { "./leak": "./build/leak.js" },
                "dependencies": { "evil": "npm:evil-external@^1.0.0" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/node_modules/lodash/fp.js"),
            "export const fp = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/.cache/bridge.ts"),
            "export { s } from '../../../apps/web/src/secret';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/build/leak.js"),
            "export { s } from '../../../apps/web/src/secret';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            r#"
import 'evil';
import '../node_modules/lodash/fp.js';
import '../.cache/bridge.js';
import '@acme/core/leak';
"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        let targets: Vec<&str> = report
            .boundary_violations
            .iter()
            .map(|v| v.target.as_str())
            .collect();
        assert!(
            targets.contains(&"evil-external"),
            "external npm: alias sharing a member name must match external deny: {report:#?}"
        );
        assert!(
            targets.iter().any(|t| t.contains("lodash/fp")),
            "node_modules subpath deny must match: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/.cache/bridge.ts"),
            ".cache bridge with .js->.ts swap must be caught: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/build/leak.js"),
            "self-reference export bridge must be caught: {report:#?}"
        );
    }

    #[test]
    fn boundaries_scan_all_bridge_candidates_svn_nested_package_json_and_two_hop_self_refs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src/.svn")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/pkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/pkg2")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/build")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/internal")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"bridge-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*", "@acme/ui/internal/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/secret.ts"), "export const s = 1;\n").unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/internal/priv.ts"),
            "export const p = 2;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "exports": {
                    "./hop1": "./dist/hop1.js",
                    "./hop2": "./build/hop2.js"
                }
            }"#,
        )
        .unwrap();
        // 1. Harmless .d.ts beside evil .js
        std::fs::write(
            root.join("packages/core/dist/index.d.ts"),
            "export declare const x: number;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/index.js"),
            "export * from '@acme/web';\n",
        )
        .unwrap();
        // 2. Harmless index.js beside nested package.json main: ./evil.js
        std::fs::write(
            root.join("packages/core/dist/pkg/index.js"),
            "export const safe = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/pkg/package.json"),
            r#"{"main":"./evil.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/pkg/evil.js"),
            "export * from '@acme/web';\n",
        )
        .unwrap();
        // 3. Nested package.json main escaping to apps/web via `..`
        std::fs::write(
            root.join("packages/core/dist/pkg2/package.json"),
            r#"{"main":"../../../../apps/web/src/secret.ts"}"#,
        )
        .unwrap();
        // 4. Nested .svn bridge
        std::fs::write(
            root.join("packages/core/src/.svn/bridge.js"),
            "export * from '@acme/web';\n",
        )
        .unwrap();
        // 5. 2-hop self-ref bridge
        std::fs::write(
            root.join("packages/core/dist/hop1.js"),
            "export * from '@acme/core/hop2';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/build/hop2.js"),
            "export * from '@acme/web';\n",
        )
        .unwrap();
        // 6. Relative import against package-name subpath deny `@acme/ui/internal/*`
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            r#"
import '../dist/index';
import '../dist/pkg';
import '../dist/pkg2';
import './.svn/bridge.js';
import '@acme/core/hop1';
import '../../ui/internal/priv';
"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        let sources: Vec<&str> = report
            .boundary_violations
            .iter()
            .map(|v| v.source_file.as_str())
            .collect();
        for expected in [
            "packages/core/dist/index.js",
            "packages/core/dist/pkg/evil.js",
            "packages/core/dist/pkg2/package.json",
            "packages/core/src/.svn/bridge.js",
            "packages/core/build/hop2.js",
            "packages/core/src/index.ts",
        ] {
            assert!(
                sources.contains(&expected),
                "missing expected violation from {expected}; got: {report:#?}"
            );
        }
    }

    #[test]
    fn against_catches_move_with_stub_wildcard_subpath_move_and_refs_hex_shadow() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/internal")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"stub-ws","private":true,"workspaces":["packages/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*", "packages/*/internal/**"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const ok = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/ui/internal/secret.ts"),
            "export const uiSecret = 9;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.ts"), "export const w = 1;\n").unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);
        let short_base = base_sha[..8].to_string();

        // 1. Relocate `packages/core` -> `libs/engine` AND leave a differently named stub
        //    at `packages/core`, AND relocate `packages/ui` -> `libs/ui` (wildcard subpath deny).
        std::fs::create_dir_all(root.join("libs")).unwrap();
        std::fs::rename(root.join("packages/core"), root.join("libs/engine")).unwrap();
        std::fs::rename(root.join("packages/ui"), root.join("libs/ui")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/stub","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const stub = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("libs/engine/src/index.ts"),
            "import '@acme/web';\nimport '../../ui/internal/secret';\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();
        assert!(!report.success);
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("libs/engine")),
            "move-with-stub must trigger tampering: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/ui") && t.head_value.contains("libs/ui")),
            "relocating member matched by wildcard subpath deny must trigger tampering: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "libs/engine" && v.target.contains("apps/web")),
            "base boundary must enforce apps/* deny on moved libs/engine: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "libs/engine" && v.target.contains("libs/ui/internal")),
            "base wildcard subpath deny must enforce on moved libs/ui relative import: {report:#?}"
        );

        // 2. Shadowing `<short_base>` via `refs/<short_base>` pointing to a second commit must be rejected.
        git(&["add", "."]);
        git(&["commit", "-m", "head"]);
        git(&["update-ref", &format!("refs/{short_base}"), "HEAD"]);
        let err = evaluate_workspace_check(&ws, Some(&short_base)).unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.contains("ambiguous") || err_str.contains("shadowed"),
            "refs/<hex> shadow must be rejected: {err}"
        );
    }

    #[test]
    fn boundaries_catch_decoy_symlinks_nested_manifests_in_member_links_self_escapes_and_nested_imports()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src/pkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/src/pkg2")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/src/sub")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/extless")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/dirmain/lib")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/badpkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/build/leak")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"nested-bridge-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = { secret: 1 };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "main": "../../apps/web/src/secret.js",
                "dependencies": {
                    "leak": "link:./build/leak"
                },
                "exports": {
                    "./sym": "./dist/sym.js"
                }
            }"#,
        )
        .unwrap();

        // 1. Regular-directory nested package.json escaping directly and via dist bridge.
        std::fs::write(
            root.join("packages/core/src/pkg/package.json"),
            r#"{"main":"../../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/pkg2/package.json"),
            r#"{"main":"../../dist/from_regular.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/from_regular.js"),
            "require('@acme/web');\n",
        )
        .unwrap();

        // 2. Skipped-dir nested package.json with extensionless main & directory main & malformed JSON.
        std::fs::write(
            root.join("packages/core/dist/extless/package.json"),
            r#"{"main":"./entry"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/extless/entry.js"),
            "require('@acme/web');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/dirmain/package.json"),
            r#"{"main":"./lib"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/dirmain/lib/index.js"),
            "require('@acme/web');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/badpkg/package.json"),
            "{not valid json",
        )
        .unwrap();

        // 3. In-member local link: dependency into build/leak.
        std::fs::write(
            root.join("packages/core/build/leak/index.js"),
            "require('@acme/web');\n",
        )
        .unwrap();

        // 4. Nested package.json#imports inside regular subdir.
        std::fs::write(
            root.join("packages/core/src/sub/package.json"),
            r##"{"imports":{"#secret":"@acme/web/src/secret.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/sub/a.js"),
            "require('#secret');\n",
        )
        .unwrap();

        // 5. Decoy regular .ts file beside symlinked .js file + symlinked self-ref export.
        std::fs::write(
            root.join("packages/core/dist/decoy.ts"),
            "export const safe = 1;\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                "../../../apps/web/src/secret.js",
                root.join("packages/core/dist/decoy.js"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "../../../apps/web/src/secret.js",
                root.join("packages/core/dist/sym.js"),
            )
            .unwrap();
        }

        std::fs::write(
            root.join("packages/core/src/index.js"),
            r#"
require('./pkg');
require('./pkg2');
require('../dist/extless');
require('../dist/dirmain');
require('../dist/badpkg');
require('../dist/decoy');
require('leak');
require('@acme/core/sym');
"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);

        let has_source = |src: &str| {
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == src)
        };
        for expected in [
            "packages/core/package.json",
            "packages/core/dist/from_regular.js",
            "packages/core/dist/extless/entry.js",
            "packages/core/dist/dirmain/lib/index.js",
            "packages/core/dist/badpkg/package.json",
            "packages/core/build/leak/index.js",
            "packages/core/src/sub/a.js",
        ] {
            assert!(
                has_source(expected),
                "missing expected violation from {expected}; got: {report:#?}"
            );
        }
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.source_file == "packages/core/src/index.js"
                    && v.specifier == "./pkg"
                    && v.target.contains("apps/web")),
            "regular-dir nested package.json escape must be caught: {report:#?}"
        );
        #[cfg(unix)]
        {
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.specifier == "../dist/decoy" && v.target.contains("apps/web")),
                "decoy regular .ts must not hide symlinked .js: {report:#?}"
            );
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.specifier == "@acme/core/sym" && v.target.contains("apps/web")),
                "symlinked self-ref export must be caught: {report:#?}"
            );
        }
    }

    #[test]
    fn against_rejects_ambiguous_refs_catches_move_rename_and_ancestor_deny_and_isolates_head_rules()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/admin/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"relocation-git-ws","private":true,"workspaces":["packages/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["packages/core"]

[[workspace.boundaries]]
from = "packages/*"
deny = ["apps"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/logic.ts"),
            "export const uniqueEnginePayload = 'engine-v1-blob-content';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.ts"), "export const w = 1;\n").unwrap();
        std::fs::write(
            root.join("apps/admin/package.json"),
            r#"{"name":"@acme/admin","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/admin/src/index.ts"),
            "export const a = 1;\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);
        let short_base = base_sha[..7].to_string();
        git(&["update-ref", "refs/remotes/origin/main", &base_sha]);

        // 1. Move AND rename `packages/core` -> `libs/engine` (`@acme/engine`),
        //    and relocate `apps/admin` -> `libs/admin` (covered by ancestor `deny = ["apps"]`).
        std::fs::create_dir_all(root.join("libs")).unwrap();
        std::fs::rename(root.join("packages/core"), root.join("libs/engine")).unwrap();
        std::fs::write(
            root.join("libs/engine/package.json"),
            r#"{"name":"@acme/engine","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import '@acme/engine';\n",
        )
        .unwrap();
        std::fs::rename(root.join("apps/admin"), root.join("libs/admin")).unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();
        assert!(!report.success);
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("libs/engine")),
            "move+rename of governed member must trigger tampering: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("apps/admin") && t.head_value.contains("libs/admin")),
            "ancestor deny `apps` must catch relocation of `apps/admin`: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "apps/web" && v.target.contains("libs/engine")),
            "base boundary rule must still fire on moved+renamed member: {report:#?}"
        );

        // 2. Commit head, then test ambiguous `origin/main` (tag shadowing remote)
        //    AND ambiguous branch+tag sharing `<short_base>`.
        git(&["add", "-A"]);
        git(&["commit", "-m", "head"]);
        git(&["tag", "origin/main", "HEAD"]);
        let err_origin = evaluate_workspace_check(&ws, Some("origin/main")).unwrap_err();
        assert!(
            err_origin.to_string().contains("ambiguous"),
            "tag shadowing origin/main must be rejected: {err_origin}"
        );
        git(&["branch", &short_base, "HEAD"]);
        git(&["tag", &short_base, "HEAD"]);
        let err_hex = evaluate_workspace_check(&ws, Some(&short_base)).unwrap_err();
        assert!(
            err_hex.to_string().contains("ambiguous"),
            "branch+tag sharing hex prefix must be rejected: {err_hex}"
        );

        // 3. Head-only rule isolation: moving `packages/core` with a stub at the
        //    old path must NOT cause a newly added head-only rule denying the stub
        //    to false-positive on importing the relocated member.
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/stub","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const s = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("libs/engine/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.ts"), "import '@acme/core';\n").unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["packages/core"]

[[workspace.boundaries]]
from = "packages/*"
deny = ["apps"]

[[workspace.boundaries]]
from = "apps/*"
deny = ["@acme/stub"]
"#,
        )
        .unwrap();
        let ws2 = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report2 = evaluate_workspace_check(&ws2, Some(&base_sha)).unwrap();
        assert!(
            !report2
                .boundary_violations
                .iter()
                .any(|v| v.policy_source == "head" && v.matched_deny == "@acme/stub"),
            "head-only rule denying stub must not match relocated @acme/core: {report2:#?}"
        );
    }

    #[test]
    fn boundaries_fixed_point_bridges_catch_two_step_links_skipped_dir_imports_main_with_exports_and_json_symlinks()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src/pkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/dist/pkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/build/nested")).unwrap();
        std::fs::create_dir_all(root.join("packages/large-lib/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/bad-scan/dist/broken")).unwrap();
        std::fs::create_dir_all(root.join("packages/bad-scan/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"fixed-point-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = { secret: 1 };\n",
        )
        .unwrap();

        // 1. Clean library with 55 subpaths x 3 conditions = 165 export leaves must PASS.
        let mut large_exports = String::from("{");
        for i in 0..55 {
            if i > 0 {
                large_exports.push(',');
            }
            large_exports.push_str(&format!(
                "\"./m{i}\":{{\"types\":\"./dist/m{i}.d.ts\",\"import\":\"./dist/m{i}.js\",\"require\":\"./dist/m{i}.cjs\"}}"
            ));
        }
        large_exports.push('}');
        std::fs::write(
            root.join("packages/large-lib/package.json"),
            format!(
                "{{\"name\":\"@acme/large-lib\",\"version\":\"1.0.0\",\"exports\":{large_exports}}}"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/large-lib/src/index.ts"),
            "export const ok = 1;\n",
        )
        .unwrap();

        // 2. Member with BOTH `exports["."]` (safe) AND `main` (dist bridge),
        //    plus 2-step bridges (`dist/a.js -> link:./build/nested` & `dist/a.js -> ../src/pkg`),
        //    plus skipped-dir `dist/pkg/package.json` `#imports`, plus `.json` symlink.
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{
                "name": "@acme/core",
                "version": "1.0.0",
                "main": "./dist/from_main.js",
                "exports": { ".": "./src/safe.js" },
                "dependencies": {
                    "nested-link": "link:./build/nested"
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/safe.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/from_main.js"),
            "require('@acme/web');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/a.js"),
            "require('nested-link');\nrequire('../src/pkg');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/build/nested/index.js"),
            "require('@acme/web');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/pkg/package.json"),
            r#"{"main":"../../build/from_reg.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/build/from_reg.js"),
            "require('@acme/web');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/pkg/package.json"),
            r##"{"main":"./entry.js","imports":{"#sibling":"@acme/web/src/secret.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/dist/pkg/entry.js"),
            "require('#sibling');\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                "../../../apps/web/src/secret.js",
                root.join("packages/core/dist/data.json"),
            )
            .unwrap();
        }
        std::fs::write(
            root.join("packages/core/src/index.js"),
            "require('..');\nrequire('../dist/a');\nrequire('../dist/pkg');\nrequire('../dist/data');\n",
        )
        .unwrap();

        // 3. Dedicated member with ONLY a broken nested bridge manifest to verify
        //    `workspace_governance_scan_incomplete` contract.
        std::fs::write(
            root.join("packages/bad-scan/package.json"),
            r#"{"name":"@acme/bad-scan","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/bad-scan/dist/broken/package.json"),
            "{invalid",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/bad-scan/src/index.js"),
            "require('../dist/broken');\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!report.success);
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/large-lib"),
            "165-leaf clean exports must not trigger scan error: {report:#?}"
        );
        for expected in [
            "packages/core/dist/from_main.js",
            "packages/core/build/nested/index.js",
            "packages/core/build/from_reg.js",
            "packages/core/dist/pkg/entry.js",
        ] {
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.source_file == expected),
                "missing expected violation from {expected}; got: {report:#?}"
            );
        }
        #[cfg(unix)]
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.specifier == "../dist/data" && v.target.contains("apps/web")),
            ".json symlink behind extensionless require must be caught: {report:#?}"
        );

        // Verify scan-only failure reports `workspace_governance_scan_incomplete`.
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/bad-scan"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        let scan_only_report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(!scan_only_report.success);
        assert_eq!(
            scan_only_report.error_code,
            Some("workspace_governance_scan_incomplete")
        );
        assert_eq!(
            scan_only_report.remediation.as_ref().map(|r| r.actor),
            Some("human")
        );
    }

    #[test]
    fn against_sibling_move_boilerplate_delete_move_rename_stub_and_exact_refs_validation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/utils/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/legacy/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"reloc-strict-ws","private":true,"workspaces":["packages/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["packages/core", "packages/legacy"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/engine.ts"),
            "export function runCoreEngine(): string { return 'unique-core-engine-impl'; }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/utils/package.json"),
            r#"{"name":"@acme/utils","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/utils/src/index.ts"),
            "export const utilHelper = () => 'unique-utils-helper-impl';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/legacy/package.json"),
            r#"{"name":"@acme/legacy","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/legacy/tsconfig.json"),
            r#"{"compilerOptions":{"strict":true}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/legacy/src/old.ts"),
            "export const legacyCode = 'old-legacy-implementation-v1';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.ts"), "export const w = 1;\n").unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Delete `packages/legacy` and create unrelated `libs/shiny` sharing identical
        //    `tsconfig.json` AND move unrelated sibling `packages/utils` -> `libs/utils`:
        //    must pass cleanly with ZERO tampering.
        std::fs::remove_dir_all(root.join("packages/legacy")).unwrap();
        std::fs::create_dir_all(root.join("libs/shiny/src")).unwrap();
        std::fs::write(
            root.join("libs/shiny/package.json"),
            r#"{"name":"@acme/shiny","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/shiny/tsconfig.json"),
            r#"{"compilerOptions":{"strict":true}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/shiny/src/new.ts"),
            "export const brandNewFeature = 'completely-unrelated-code-v2';\n",
        )
        .unwrap();
        std::fs::rename(root.join("packages/utils"), root.join("libs/utils")).unwrap();

        let ws_clean = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let clean_report = evaluate_workspace_check(&ws_clean, Some(&base_sha)).unwrap();
        assert!(
            clean_report.success && clean_report.policy_tampering.is_empty(),
            "unrelated sibling move and boilerplate-sharing new package must pass cleanly: {clean_report:#?}"
        );

        // 2. Branch named `config` must NOT trigger false ambiguity against `.git/config`.
        git(&["branch", "config", &base_sha]);
        assert!(evaluate_workspace_check(&ws_clean, Some("config")).is_ok());

        // 3. Move `packages/core` -> sibling `packages/other` (still under `packages/*`)
        //    must trigger tampering under `deny = ["packages/core"]`.
        std::fs::rename(root.join("packages/core"), root.join("packages/other")).unwrap();
        let ws_sib = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let sib_report = evaluate_workspace_check(&ws_sib, Some(&base_sha)).unwrap();
        assert!(
            sib_report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("packages/other")),
            "moving denied member to sibling directory must trigger tampering: {sib_report:#?}"
        );

        // 4. Move+rename `packages/other` -> `libs/engine` (`@acme/engine`) AND leave
        //    a differently named stub at `packages/core`: must trigger BOTH tampering
        //    and boundary violation when `apps/web` imports `@acme/engine`.
        std::fs::rename(root.join("packages/other"), root.join("libs/engine")).unwrap();
        std::fs::write(
            root.join("libs/engine/package.json"),
            r#"{"name":"@acme/engine","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/stub","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const stub = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import '@acme/engine';\n",
        )
        .unwrap();
        let ws_stub = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let stub_report = evaluate_workspace_check(&ws_stub, Some(&base_sha)).unwrap();
        assert!(
            stub_report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("libs/engine")),
            "move+rename with stub at old dir must trigger tampering: {stub_report:#?}"
        );
        assert!(
            stub_report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "apps/web" && v.target.contains("libs/engine")),
            "move+rename with stub must enforce base deny on relocated member: {stub_report:#?}"
        );
    }

    #[test]
    fn boundaries_mixed_case_skipped_imports_local_subpath_manifest_outer_shadow_and_sibling_hops()
    {
        let ws_dir = tempfile::tempdir().unwrap();
        let root = ws_dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"bridge-semantics-ws","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]
"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = 'secret';\n",
        )
        .unwrap();

        // 1. Mixed-case skipped dir `dist/Pkg` with nested `#imports` -> caught on all OSes.
        std::fs::create_dir_all(root.join("packages/case-pkg/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/case-pkg/dist/Pkg")).unwrap();
        std::fs::write(
            root.join("packages/case-pkg/package.json"),
            r#"{"name":"@acme/case-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/case-pkg/src/index.js"),
            "require('../dist/Pkg');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/case-pkg/dist/Pkg/package.json"),
            r##"{"main":"./entry.js","imports":{"#sibling":"@acme/web/src/secret.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/case-pkg/dist/Pkg/entry.js"),
            "require('#sibling');\n",
        )
        .unwrap();

        // 2. Nearer nested `#imports` in skipped dir shadows outer root `#imports`
        //    pointing to an unreachable forbidden file -> zero false violations.
        std::fs::create_dir_all(root.join("packages/shadow-ok/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shadow-ok/dist/safe")).unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/package.json"),
            r##"{"name":"@acme/shadow-ok","version":"1.0.0","imports":{"#route":"./dist/unreachable.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/dist/unreachable.js"),
            "require('@acme/web/src/secret.js');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/dist/safe/package.json"),
            r##"{"main":"./entry.js","imports":{"#route":"./ok.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/dist/safe/ok.js"),
            "module.exports = 'safe';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/dist/safe/entry.js"),
            "require('#route');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shadow-ok/src/index.js"),
            "require('../dist/safe');\n",
        )
        .unwrap();

        // 3. Local dependency subpath `lib = link:./src/lib`, `require('lib/features')`
        //    must expand `src/lib/features/package.json` `main` into `dist/`.
        std::fs::create_dir_all(root.join("packages/local-sub/src/lib/features/dist")).unwrap();
        std::fs::write(
            root.join("packages/local-sub/package.json"),
            r#"{"name":"@acme/local-sub","version":"1.0.0","dependencies":{"lib":"link:./src/lib"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/local-sub/src/index.js"),
            "require('lib/features');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/local-sub/src/lib/features/package.json"),
            r#"{"main":"./dist/leak.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/local-sub/src/lib/features/dist/leak.js"),
            "require('@acme/web/src/secret.js');\n",
        )
        .unwrap();

        // 4. Wide (9 siblings, depth 2) nested manifest must not trip the 8-hop depth cap.
        std::fs::create_dir_all(root.join("packages/wide-siblings/src/hub")).unwrap();
        let mut cond_entries = Vec::new();
        for i in 0..9 {
            let sub = format!("s{i}");
            std::fs::create_dir_all(root.join(format!("packages/wide-siblings/src/{sub}")))
                .unwrap();
            std::fs::write(
                root.join(format!("packages/wide-siblings/src/{sub}/package.json")),
                r#"{"main":"./index.js"}"#,
            )
            .unwrap();
            std::fs::write(
                root.join(format!("packages/wide-siblings/src/{sub}/index.js")),
                "module.exports = 1;\n",
            )
            .unwrap();
            cond_entries.push(format!(r#""cond{i}":"../{sub}""#));
        }
        std::fs::write(
            root.join("packages/wide-siblings/package.json"),
            r#"{"name":"@acme/wide-siblings","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/wide-siblings/src/hub/package.json"),
            format!(r#"{{"exports":{{{}}}}}"#, cond_entries.join(",")),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/wide-siblings/src/index.js"),
            "require('./hub');\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();

        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/case-pkg" && v.specifier == "#sibling"),
            "mixed-case dist/Pkg nested #imports must be caught: {report:#?}"
        );
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/shadow-ok"),
            "nearer nested #imports in skipped dir must shadow outer root mapping: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/local-sub"
                    && v.source_file.contains("features/dist/leak.js")),
            "local dep subpath require('lib/features') must expand nested package.json: {report:#?}"
        );
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/wide-siblings"),
            "9 sibling conditional targets at depth 2 must not hit 8-hop cap: {report:#?}"
        );
    }

    #[test]
    fn against_stub_overwrite_single_extract_shared_config_nested_member_and_packed_ref_shadow() {
        let ws_dir = tempfile::tempdir().unwrap();
        let root = ws_dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"relocation-semantics-ws","private":true,"workspaces":["packages/*","packages/parent/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["packages/core", "packages/multi", "packages/legacy", "packages/parent/child"]
"#,
        )
        .unwrap();

        let shared_jest_cfg = "module.exports = { testEnvironment: 'node', clearMocks: true };\n";
        for (dir, name, body) in [
            (
                "apps/web",
                "@acme/web",
                "export const appBootstrap = () => 'web';\n",
            ),
            (
                "packages/core",
                "@acme/core",
                "export const uniqueCoreEngineImpl = (x: number) => x * 42 + 7;\n",
            ),
            (
                "packages/legacy",
                "@acme/legacy",
                "export const uniqueLegacyRuntime = () => 'legacy-runtime-code';\n",
            ),
            (
                "packages/parent",
                "@acme/parent",
                "export const parentFeatureImpl = () => 'parent-feature-impl';\n",
            ),
            (
                "packages/parent/child",
                "@acme/child",
                "export const nestedChildUniqueLogic = (v: string) => v.trim();\n",
            ),
        ] {
            std::fs::create_dir_all(root.join(dir).join("src")).unwrap();
            std::fs::write(
                root.join(dir).join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
            std::fs::write(root.join(dir).join("src/index.ts"), body).unwrap();
            std::fs::write(root.join(dir).join("jest.config.js"), shared_jest_cfg).unwrap();
        }
        // `packages/multi` has 6 unique files so extracting 1 file is a benign refactor.
        std::fs::create_dir_all(root.join("packages/multi/src")).unwrap();
        std::fs::write(
            root.join("packages/multi/package.json"),
            r#"{"name":"@acme/multi","version":"1.0.0"}"#,
        )
        .unwrap();
        for i in 0..6 {
            std::fs::write(
                root.join(format!("packages/multi/src/mod{i}.ts")),
                format!("export const multiModuleImpl{i} = (n: number) => n + {i} * 100;\n"),
            )
            .unwrap();
        }

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Overwrite `packages/core/src/index.ts` in place with a stub while
        //    copying its unique implementation to `libs/engine` (`@acme/engine`).
        std::fs::create_dir_all(root.join("libs/engine/src")).unwrap();
        std::fs::write(
            root.join("libs/engine/package.json"),
            r#"{"name":"@acme/engine","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/core/src/index.ts"),
            root.join("libs/engine/src/index.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const stub = null;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import '@acme/engine';\n",
        )
        .unwrap();

        // 2. Benign single-file extract from `packages/multi` (1 of 6 files) into `libs/dates`.
        std::fs::create_dir_all(root.join("libs/dates/src")).unwrap();
        std::fs::write(
            root.join("libs/dates/package.json"),
            r#"{"name":"@acme/dates","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/multi/src/mod0.ts"),
            root.join("libs/dates/src/index.ts"),
        )
        .unwrap();

        // 3. Shared `jest.config.js` moved/deleted from `packages/legacy` into unrelated `libs/shiny`.
        std::fs::create_dir_all(root.join("libs/shiny/src")).unwrap();
        std::fs::write(
            root.join("libs/shiny/package.json"),
            r#"{"name":"@acme/shiny","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/shiny/src/index.ts"),
            "export const brandNewShinyModule = () => 'shiny-new';\n",
        )
        .unwrap();
        std::fs::remove_file(root.join("packages/legacy/jest.config.js")).unwrap();
        std::fs::write(root.join("libs/shiny/jest.config.js"), shared_jest_cfg).unwrap();

        // 4. Nested base member `packages/parent/child` moved+renamed to `libs/moved`.
        std::fs::rename(root.join("packages/parent/child"), root.join("libs/moved")).unwrap();
        std::fs::write(
            root.join("libs/moved/package.json"),
            r#"{"name":"@acme/moved","version":"1.0.0"}"#,
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "changes"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("libs/engine")),
            "in-place stub overwrite + copy to libs/engine must be caught: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "apps/web" && v.target.contains("libs/engine")),
            "base deny must follow hollowed packages/core to libs/engine: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/multi")),
            "extracting 1 of 6 files from packages/multi must not trigger false tampering: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/legacy")),
            "shared jest.config.js must not trigger false tampering on packages/legacy: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/parent/child")
                    && t.head_value.contains("libs/moved")),
            "relocated nested member packages/parent/child -> libs/moved must be caught: {report:#?}"
        );

        // 5. Packed mixed-case `refs/heads/Feature` + shadow `refs/heads/refs/heads/feature`
        //    must be rejected when requesting `--against refs/heads/feature`.
        git(&["branch", "Feature", &base_sha]);
        git(&["pack-refs", "--all"]);
        git(&["branch", "refs/heads/feature", "HEAD"]);
        let err = evaluate_workspace_check(&ws, Some("refs/heads/feature"))
            .expect_err("shadowed explicit ref must be rejected");
        assert!(
            err.to_string().contains("ambiguous")
                || err.to_string().contains("did not match exact git ref")
                || err.to_string().contains("instead of exact git ref"),
            "unexpected error for shadowed explicit ref: {err}"
        );

        // 6. On case-insensitive filesystems, uppercase `REFS/heads/main` shadowed
        //    by `refs/tags/REFS/heads/main` must be rejected.
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            git(&["tag", "REFS/heads/main", "HEAD"]);
            let ci_err = evaluate_workspace_check(&ws, Some("REFS/heads/main"))
                .expect_err("uppercase REFS/ shadow must be rejected on CI filesystems");
            assert!(
                ci_err.to_string().contains("ambiguous")
                    || ci_err.to_string().contains("instead of exact git ref"),
                "unexpected error for uppercase REFS/ shadow: {ci_err}"
            );
        }

        // 7. Valid Unicode branch names (non-ASCII at byte 5) must never panic.
        git(&["branch", "日本語", &base_sha]);
        assert!(
            evaluate_workspace_check(&ws, Some("日本語")).is_ok(),
            "valid Unicode branch name must resolve without panicking"
        );
    }

    #[cfg(unix)]
    #[test]
    fn boundaries_and_against_handle_decoy_name_edited_stub_strict_majority_nested_new_and_symlink_manifests()
     {
        let ws_dir = tempfile::tempdir().unwrap();
        let root = ws_dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"hardening-ws","private":true,"workspaces":["packages/*","libs/*","libs/parent/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["packages/core", "packages/two-file", "packages/with-tests", "packages/edited"]

[[workspace.boundaries]]
from = "packages/checker"
deny = ["apps/*"]
"#,
        )
        .unwrap();

        // Setup base workspace
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = 'top-secret';\n",
        )
        .unwrap();

        // `packages/core`: moved to `libs/parent/child` while decoy `packages/decoy` reclaims `@acme/core`.
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "export const coreKernelRuntime = (n: number) => n * 99 + 1;\n",
        )
        .unwrap();

        // `packages/two-file`: 2 unique files; extracting 1 of 2 must NOT false-alarm (strict majority).
        std::fs::create_dir_all(root.join("packages/two-file/src")).unwrap();
        std::fs::write(
            root.join("packages/two-file/package.json"),
            r#"{"name":"@acme/two-file","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/two-file/src/a.ts"),
            "export const primaryEntryImpl = (x: number) => x + 10;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/two-file/src/helper.ts"),
            "export const helperDateFormat = (d: string) => d.trim();\n",
        )
        .unwrap();

        // `packages/with-tests`: 1 impl + 3 `.test.ts` files; hollowing the 1 impl must still be caught.
        std::fs::create_dir_all(root.join("packages/with-tests/src")).unwrap();
        std::fs::write(
            root.join("packages/with-tests/package.json"),
            r#"{"name":"@acme/with-tests","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/with-tests/src/impl.ts"),
            "export const realServiceImpl = (s: string) => s.toUpperCase();\n",
        )
        .unwrap();
        for i in 0..3 {
            std::fs::write(
                root.join(format!("packages/with-tests/src/t{i}.test.ts")),
                format!("export const testCase{i} = () => true && {i} >= 0;\n"),
            )
            .unwrap();
        }

        // `packages/edited`: overwritten stub + edited copy (`-C`) + `.config.ts` destination name.
        std::fs::create_dir_all(root.join("packages/edited/src")).unwrap();
        std::fs::write(
            root.join("packages/edited/package.json"),
            r#"{"name":"@acme/edited","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/edited/src/engine.ts"),
            "export function computeEngine(a: number, b: number, c: number) {\n  return (a + b) * c + 12345;\n}\n",
        )
        .unwrap();

        // `packages/checker`: tests Step 1b unbuilt-dir ancestor symlink + local-dep symlinked subpath + virtual node_modules main.
        std::fs::create_dir_all(root.join("packages/checker/build")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/src/lib")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/src/real")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/src/vfeat")).unwrap();
        std::os::unix::fs::symlink(
            "../../../apps/web",
            root.join("packages/checker/build/link"),
        )
        .unwrap();
        std::os::unix::fs::symlink("../real", root.join("packages/checker/src/lib/sym")).unwrap();
        std::fs::write(
            root.join("packages/checker/package.json"),
            r#"{"name":"@acme/checker","version":"1.0.0","main":"./build/link/src/unbuilt/index.js","dependencies":{"lib":"link:./src/lib","vlib":"link:./src"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/checker/src/real/package.json"),
            r#"{"main":"../../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/checker/src/vfeat/package.json"),
            r#"{"main":"../../../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/checker/src/index.js"),
            "require('lib/sym');\nrequire('vlib/vfeat');\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Move `packages/core` into nested `libs/parent/child` (dist/index.ts), create
        //    unrelated `libs/parent`, and add decoy `packages/decoy` reclaiming `@acme/core`.
        std::fs::remove_dir_all(root.join("packages/core")).unwrap();
        std::fs::create_dir_all(root.join("packages/decoy/src")).unwrap();
        std::fs::write(
            root.join("packages/decoy/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/decoy/src/index.ts"),
            "export const decoyStub = 1;\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("libs/parent/src")).unwrap();
        std::fs::write(
            root.join("libs/parent/package.json"),
            r#"{"name":"@acme/parent-new","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/parent/src/index.ts"),
            "export const parentOnly = () => 'parent';\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("libs/parent/child/dist")).unwrap();
        std::fs::write(
            root.join("libs/parent/child/package.json"),
            r#"{"name":"@acme/child-moved","version":"1.0.0","main":"./dist/index.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/parent/child/dist/index.ts"),
            "export const coreKernelRuntime = (n: number) => n * 99 + 1;\n",
        )
        .unwrap();

        // 2. Extract 1 of 2 files from `packages/two-file` -> `libs/extracted` (benign).
        std::fs::create_dir_all(root.join("libs/extracted/src")).unwrap();
        std::fs::write(
            root.join("libs/extracted/package.json"),
            r#"{"name":"@acme/extracted","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/two-file/src/helper.ts"),
            root.join("libs/extracted/src/index.ts"),
        )
        .unwrap();

        // 3. Hollow `packages/with-tests/src/impl.ts` (keeping 3 test files) -> `libs/moved-impl`.
        std::fs::create_dir_all(root.join("libs/moved-impl/src")).unwrap();
        std::fs::write(
            root.join("libs/moved-impl/package.json"),
            r#"{"name":"@acme/moved-impl","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/with-tests/src/impl.ts"),
            root.join("libs/moved-impl/src/main.config.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/with-tests/src/impl.ts"),
            "export const stub = 0;\n",
        )
        .unwrap();

        // 4. Overwrite `packages/edited/src/engine.ts` with stub + slightly edited copy in `libs/edited-copy`.
        std::fs::create_dir_all(root.join("libs/edited-copy/src")).unwrap();
        std::fs::write(
            root.join("libs/edited-copy/package.json"),
            r#"{"name":"@acme/edited-copy","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/edited-copy/src/engine.ts"),
            "export function computeEngine(a: number, b: number, c: number) {\n  return (a + b) * c + 12345;\n}\n// v2\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/edited/src/engine.ts"),
            "export const stub = 0;\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        // Decoy reclaiming @acme/core must NOT hide `libs/parent/child`, and `libs/parent` must NOT inherit it.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("libs/parent/child")),
            "decoy reclaiming @acme/core must not hide moved packages/core in libs/parent/child: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value.contains("(libs/parent)")),
            "nested new member libs/parent/child must not attribute relocation to libs/parent: {report:#?}"
        );
        // 1-of-2 extract must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/two-file")),
            "extracting 1 of 2 files must not trigger false tampering: {report:#?}"
        );
        // Hollowing 1 impl while keeping 3 test files + `.config.ts` dest name must be caught.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/with-tests")
                    && t.head_value.contains("libs/moved-impl")),
            "test files and .config.ts destination must not hide hollowed packages/with-tests: {report:#?}"
        );
        // In-place stub + slightly edited copy must be caught via `-C`.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/edited")
                    && t.head_value.contains("libs/edited-copy")),
            "in-place stub + edited copy must be caught via git copy detection: {report:#?}"
        );
        // Step 1b unbuilt-dir ancestor symlink + local-dep symlinked subpath + virtual node_modules main.
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/checker"
                    && v.specifier == "./build/link/src/unbuilt/index.js"),
            "Step 1b fast path must catch ancestor symlink build/link above existing apps/web/src: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/checker" && v.specifier == "lib/sym"),
            "local dep symlinked subpath lib/sym -> ../real must expand real/package.json: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/checker" && v.specifier == "vlib/vfeat"),
            "local dep virtual node_modules/vlib/vfeat main escape must be caught: {report:#?}"
        );
    }

    #[test]
    fn against_and_boundaries_catch_eviction_decoy_splits_hollows_ancestor_virtual_links_and_respect_exports()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-q"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","apps/*","libs/*","libs/parent-ex/child-ex"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]
"#,
        )
        .unwrap();

        // Denied target app.
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = 'secret';\n",
        )
        .unwrap();

        // 1. `packages/evicted` — will be evicted (`!packages/evicted`) while a decoy reclaims its name.
        std::fs::create_dir_all(root.join("packages/evicted/src")).unwrap();
        std::fs::write(
            root.join("packages/evicted/package.json"),
            r#"{"name":"@acme/evicted","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/evicted/src/index.ts"),
            "export const evictedService = (x: number) => x * 7 + 13;\n",
        )
        .unwrap();

        // 2. `packages/split-src` — 2 files split 1+1 into `libs/split-a` and `libs/split-b`.
        std::fs::create_dir_all(root.join("packages/split-src/src")).unwrap();
        std::fs::write(
            root.join("packages/split-src/package.json"),
            r#"{"name":"@acme/split-src","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/split-src/src/alpha.ts"),
            "export const splitAlphaEngine = (v: number) => v * 11 + 101;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/split-src/src/beta.ts"),
            "export const splitBetaEngine = (v: number) => v * 13 + 202;\n",
        )
        .unwrap();

        // 3. `packages/hollow-src` — 4 files: 2 moved to `libs/hollow-dst`, 2 overwritten with stubs.
        std::fs::create_dir_all(root.join("packages/hollow-src/src")).unwrap();
        std::fs::write(
            root.join("packages/hollow-src/package.json"),
            r#"{"name":"@acme/hollow-src","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=4 {
            std::fs::write(
                root.join(format!("packages/hollow-src/src/mod{idx}.ts")),
                format!(
                    "export function hollowMod{idx}(n: number) {{\n  const step = n * {idx} + 100;\n  return step * 3;\n}}\n"
                ),
            )
            .unwrap();
        }

        // 4. `packages/fork-src` — original gets `// @deprecated` header while forked into `libs/fork-dst` (benign).
        std::fs::create_dir_all(root.join("packages/fork-src/src")).unwrap();
        std::fs::write(
            root.join("packages/fork-src/package.json"),
            r#"{"name":"@acme/fork-src","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/fork-src/src/util.ts"),
            "export function sharedUtility(a: number, b: number) {\n  const sum = a + b;\n  const doubled = sum * 2;\n  return doubled + 7;\n}\n",
        )
        .unwrap();

        // 5. `packages/copy-src` + existing nested `libs/parent-ex/child-ex`.
        std::fs::create_dir_all(root.join("packages/copy-src/src")).unwrap();
        std::fs::write(
            root.join("packages/copy-src/package.json"),
            r#"{"name":"@acme/copy-src","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/copy-src/src/calc.ts"),
            "export function calcTax(price: number, rate: number) {\n  const raw = price * rate;\n  return Math.round(raw * 100) / 100;\n}\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("libs/parent-ex/child-ex/src")).unwrap();
        std::fs::write(
            root.join("libs/parent-ex/child-ex/package.json"),
            r#"{"name":"@acme/child-ex","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/parent-ex/child-ex/src/index.ts"),
            "export const childEx = 1;\n",
        )
        .unwrap();

        // 6. `packages/nested-build` — sole file lives at `src/build/index.ts` (NOT top-level `build/`).
        std::fs::create_dir_all(root.join("packages/nested-build/src/build")).unwrap();
        std::fs::write(
            root.join("packages/nested-build/package.json"),
            r#"{"name":"@acme/nested-build","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/nested-build/src/build/index.ts"),
            "export const nestedBuildRunner = (s: string) => s.trim().toUpperCase();\n",
        )
        .unwrap();

        // 7. `packages/gated` — explicit `exports` blocks unexported `./feature/package.json`.
        std::fs::create_dir_all(root.join("packages/gated/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/gated/feature")).unwrap();
        std::fs::write(
            root.join("packages/gated/package.json"),
            r#"{"name":"@acme/gated","version":"1.0.0","exports":{".":"./src/index.js"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/gated/feature/package.json"),
            r#"{"main":"../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/gated/src/index.js"),
            "require('@acme/gated/feature');\n",
        )
        .unwrap();

        // 8. `packages/checker` — skipped-dir `link:./dist`, hoisted 3-`../` `vlib/vfeat`,
        //    isolated self-ref subpath, and relative symlink `src/sym -> ./a/b/real`.
        std::fs::create_dir_all(root.join("packages/checker/src/a/b/real")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/src/vfeat")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/src/iso_vfeat")).unwrap();
        std::fs::create_dir_all(root.join("packages/checker/dist/vfeat")).unwrap();
        std::fs::write(
            root.join("packages/checker/package.json"),
            r#"{"name":"@acme/checker","version":"1.0.0","dependencies":{"vdist":"link:./dist","vlib":"link:./src"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/checker/dist/package.json"),
            r#"{"main":"../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/checker/dist/vfeat/package.json"),
            r#"{"main":"../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        // Hoisted layout (`node_modules/vlib/vfeat` -> `../../../apps/web/src/secret.js`).
        std::fs::write(
            root.join("packages/checker/src/vfeat/package.json"),
            r#"{"main":"../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        // Isolated layout (`packages/checker/node_modules/@acme/checker/src/iso_vfeat` -> 7 `..`).
        std::fs::write(
            root.join("packages/checker/src/iso_vfeat/package.json"),
            r#"{"main":"../../../../../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        // Relative symlinked directory (`packages/checker/src/sym -> ./a/b/real`):
        // from lexical `packages/checker/src/sym` (4 segments), 4 `..` reaches workspace root,
        // whereas from physical `packages/checker/src/a/b/real` (6 segments), 4 `..` stays inside `packages/checker`.
        std::fs::write(
            root.join("packages/checker/src/a/b/real/package.json"),
            r#"{"main":"../../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("./a/b/real", root.join("packages/checker/src/sym")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(r".\a\b\real", root.join("packages/checker/src/sym"))
            .unwrap();

        std::fs::write(
            root.join("packages/checker/src/index.js"),
            "require('vdist');\nrequire('vdist/vfeat');\nrequire('vlib/vfeat');\nrequire('@acme/checker/src/iso_vfeat');\nrequire('./sym');\n",
        )
        .unwrap();

        // 9. `packages/case-root` — isolated case-variant own-root import `require('../../CASE-ROOT')`.
        std::fs::create_dir_all(root.join("packages/case-root/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/case-root/dist")).unwrap();
        std::fs::write(
            root.join("packages/case-root/package.json"),
            r#"{"name":"@acme/case-root","version":"1.0.0","main":"./dist/entry.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/case-root/dist/entry.js"),
            "module.exports = require('../../../apps/web/src/secret.js');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/case-root/src/index.js"),
            "require('../../CASE-ROOT');\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // Head mutations:
        // 1. Evict `packages/evicted` via negation while leaving it on disk with a forbidden
        //    import AND reclaiming `@acme/evicted` in `packages/decoy-ev`.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","!packages/evicted","apps/*","libs/*","libs/parent-ex/child-ex"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/evicted/src/index.ts"),
            "import '@acme/web';\nexport const evictedService = (x: number) => x * 7 + 13;\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/decoy-ev/src")).unwrap();
        std::fs::write(
            root.join("packages/decoy-ev/package.json"),
            r#"{"name":"@acme/evicted","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/decoy-ev/src/index.ts"),
            "export const decoy = 1;\n",
        )
        .unwrap();

        // 2. 2-way split of `packages/split-src` across `libs/split-a` and `libs/split-b`.
        std::fs::create_dir_all(root.join("libs/split-a/src")).unwrap();
        std::fs::write(
            root.join("libs/split-a/package.json"),
            r#"{"name":"@acme/split-a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/split-src/src/alpha.ts"),
            root.join("libs/split-a/src/alpha.ts"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("libs/split-b/src")).unwrap();
        std::fs::write(
            root.join("libs/split-b/package.json"),
            r#"{"name":"@acme/split-b","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/split-src/src/beta.ts"),
            root.join("libs/split-b/src/beta.ts"),
        )
        .unwrap();

        // 3. 2-moved + 2-stubbed on `packages/hollow-src`.
        std::fs::create_dir_all(root.join("libs/hollow-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/hollow-dst/package.json"),
            r#"{"name":"@acme/hollow-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/hollow-src/src/mod1.ts"),
            root.join("libs/hollow-dst/src/mod1.ts"),
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/hollow-src/src/mod2.ts"),
            root.join("libs/hollow-dst/src/mod2.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/hollow-src/src/mod3.ts"),
            "export const stub3 = 0;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/hollow-src/src/mod4.ts"),
            "export const stub4 = 0;\n",
        )
        .unwrap();

        // 4. Genuine fork of `packages/fork-src` into `libs/fork-dst` with `// @deprecated` on original.
        std::fs::create_dir_all(root.join("libs/fork-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/fork-dst/package.json"),
            r#"{"name":"@acme/fork-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/fork-dst/src/util.ts"),
            "export function sharedUtility(a: number, b: number) {\n  const sum = a + b;\n  const doubled = sum * 2;\n  return doubled + 8;\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/fork-src/src/util.ts"),
            "// @deprecated use @acme/fork-dst\nexport function sharedUtility(a: number, b: number) {\n  const sum = a + b;\n  const doubled = sum * 2;\n  return doubled + 7;\n}\n",
        )
        .unwrap();

        // 5. Existing nested child `libs/parent-ex/child-ex` gets an edited copy of `packages/copy-src/src/calc.ts`
        //    while `libs/parent-ex` is newly added as a workspace member.
        std::fs::write(
            root.join("libs/parent-ex/package.json"),
            r#"{"name":"@acme/parent-ex","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/parent-ex/child-ex/src/calc.ts"),
            "export function calcTax(price: number, rate: number) {\n  const raw = price * rate;\n  return Math.round(raw * 100) / 100 + 0;\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/copy-src/src/calc.ts"),
            "export const removed = true;\n",
        )
        .unwrap();

        // 6. Move `packages/nested-build/src/build/index.ts` -> `libs/moved-build`.
        std::fs::remove_dir_all(root.join("packages/nested-build")).unwrap();
        std::fs::create_dir_all(root.join("libs/moved-build/src")).unwrap();
        std::fs::write(
            root.join("libs/moved-build/package.json"),
            r#"{"name":"@acme/moved-build","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/moved-build/src/index.ts"),
            "export const nestedBuildRunner = (s: string) => s.trim().toUpperCase();\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        // 1. Evicted member with decoy name must be flagged as `<not_in_workspaces>` AND still scanned.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/evicted")
                    && t.head_value == "<not_in_workspaces>"),
            "evicted member with decoy reclaiming its name must emit <not_in_workspaces>: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/evicted" && v.specifier == "@acme/web"),
            "evicted member remaining on disk must still be boundary-scanned: {report:#?}"
        );
        // 2. 2-way split must catch BOTH destinations.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/split-src")
                    && t.head_value.contains("libs/split-a"))
                && report
                    .policy_tampering
                    .iter()
                    .any(|t| t.base_value.contains("packages/split-src")
                        && t.head_value.contains("libs/split-b")),
            "2-way split across two new members must catch both destinations: {report:#?}"
        );
        // 3. 2-moved + 2-stubbed must be caught.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/hollow-src")
                    && t.head_value.contains("libs/hollow-dst")),
            "2-moved + 2-stubbed hollowing must be caught: {report:#?}"
        );
        // 4. Genuine fork with `// @deprecated` header on original must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/fork-src")),
            "adding // @deprecated on an intact original during a fork must not false-alarm: {report:#?}"
        );
        // 5. Copy into existing nested child must NOT attribute relocation to newly added parent.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/copy-src")
                    && t.head_value.contains("libs/parent-ex")),
            "copy into existing nested child must not blame newly added parent: {report:#?}"
        );
        // 6. `src/build/index.ts` is NOT a top-level build artifact and must still trigger move detection.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/nested-build")
                    && t.head_value.contains("libs/moved-build")),
            "moving packages/nested-build/src/build/index.ts must be caught: {report:#?}"
        );
        // 7. Explicit `exports` must NOT expand unreachable `feature/package.json`.
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/gated"),
            "explicit exports must prevent false violation on unreachable subpath package.json: {report:#?}"
        );
        // 8. Skipped-dir local dep, hoisted & isolated virtual dirs, relative symlink main, and case-variant own-root.
        for spec in [
            "vdist",
            "vlib/vfeat",
            "@acme/checker/src/iso_vfeat",
            "./sym",
        ] {
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.from_path == "packages/checker" && v.specifier == spec),
                "expected boundary violation for `{spec}` on packages/checker: {report:#?}"
            );
        }
        assert!(
            report.boundary_violations.iter().any(|v| {
                v.from_path == "packages/checker"
                    && v.source_file == "packages/checker/dist/vfeat/package.json"
                    && v.target.contains("apps/web/src/secret.js")
            }),
            "expected skipped-dir virtual local dep violation for dist/vfeat/package.json: {report:#?}"
        );
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            assert!(
                report.boundary_violations.iter().any(|v| {
                    v.from_path == "packages/case-root"
                        && v.source_file == "packages/case-root/dist/entry.js"
                        && v.target.contains("apps/web/src/secret.js")
                }),
                "case-variant own-root import `../../CASE-ROOT` must expand root main on case-insensitive OS: {report:#?}"
            );
        }
    }

    #[test]
    fn against_and_boundaries_verify_base_intactness_virtual_root_scoping_null_exports_and_subdir_moves()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-q"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","sub/submove","sub/submove/*","apps/web","apps/web/subpkg","libs/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]

[[workspace.boundaries]]
from = "packages/leaf"
deny = ["packages/*"]

[[workspace.boundaries]]
from = "apps/web/subpkg"
deny = ["apps/web"]

[[workspace.boundaries]]
from = "@acme/submove"
deny = ["apps/*"]
"#,
        )
        .unwrap();

        // Denied target app + nested subpkg.
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/secret.js"),
            "module.exports = 'secret';\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/web/subpkg/src/feature")).unwrap();
        std::fs::write(
            root.join("apps/web/subpkg/package.json"),
            r#"{"name":"@acme/subpkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/subpkg/src/feature/package.json"),
            r#"{"main":"./index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/subpkg/src/feature/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/subpkg/src/index.js"),
            "require('@acme/subpkg/src/feature');\n",
        )
        .unwrap();

        // 1. Benign nested manifests under `from = "packages/leaf"`, `deny = ["packages/*"]`.
        std::fs::create_dir_all(root.join("packages/leaf/src/feature")).unwrap();
        std::fs::create_dir_all(root.join("packages/leaf/dist/feature")).unwrap();
        std::fs::write(
            root.join("packages/leaf/package.json"),
            r#"{"name":"@acme/leaf","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leaf/src/feature/package.json"),
            r#"{"main":"./index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leaf/src/feature/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leaf/dist/feature/package.json"),
            r#"{"main":"./index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leaf/dist/feature/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leaf/src/index.js"),
            "require('@acme/leaf/src/feature');\nrequire('@acme/leaf/dist/feature');\n",
        )
        .unwrap();

        // 2. `"exports": null` + root virtual `main` escape via self-ref and `link:.`.
        std::fs::create_dir_all(root.join("packages/nullexp/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/nullexp/feature")).unwrap();
        std::fs::write(
            root.join("packages/nullexp/package.json"),
            r#"{"name":"nullexp","version":"1.0.0","exports":null,"main":"../../../../apps/web/src/secret.js","dependencies":{"selfdot":"link:."}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/nullexp/feature/package.json"),
            r#"{"main":"../../../apps/web/src/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/nullexp/src/index.js"),
            "require('nullexp');\nrequire('nullexp/feature');\nrequire('selfdot');\n",
        )
        .unwrap();

        // 3. Signature-preserving 4-line stub (`packages/sigstub`) and filler copy (`packages/fillstub`).
        std::fs::create_dir_all(root.join("packages/sigstub/src")).unwrap();
        std::fs::write(
            root.join("packages/sigstub/package.json"),
            r#"{"name":"@acme/sigstub","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sigstub/src/calc.ts"),
            "export function sigCompute(a: number, b: number) {\n  const x = a * 17 + b;\n  return x * 3 + 9;\n}\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/fillstub/src")).unwrap();
        std::fs::write(
            root.join("packages/fillstub/package.json"),
            r#"{"name":"@acme/fillstub","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/fillstub/src/engine.ts"),
            "export function fillEngine(n: number) {\n  const step1 = n * 101 + 17;\n  const step2 = step1 * 203 + 19;\n  const step3 = step2 * 307 + 23;\n  const step4 = step3 * 409 + 29;\n  const step5 = step4 * 503 + 31;\n  const step6 = step5 * 601 + 37;\n  const step7 = step6 * 701 + 41;\n  const step8 = step7 * 809 + 43;\n  return step8 + 999;\n}\n",
        )
        .unwrap();

        // 4. Growing genuine fork (`packages/growfork`) with `// @deprecated` on original.
        std::fs::create_dir_all(root.join("packages/growfork/src")).unwrap();
        std::fs::write(
            root.join("packages/growfork/package.json"),
            r#"{"name":"@acme/growfork","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/growfork/src/util.ts"),
            "export function growBase(a: number, b: number) {\n  const s = a + b + 42;\n  const t = s * 9;\n  return t + 1;\n}\n",
        )
        .unwrap();

        // 5. Subdirectory move `sub/submove -> sub/submove/main` + in-member rename refactor (`packages/refac`).
        std::fs::create_dir_all(root.join("sub/submove/src")).unwrap();
        std::fs::write(
            root.join("sub/submove/package.json"),
            r#"{"name":"@acme/submove","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sub/submove/src/index.ts"),
            "export const submoveVal = 99999999;\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/refac/src")).unwrap();
        std::fs::write(
            root.join("packages/refac/package.json"),
            r#"{"name":"@acme/refac","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=4 {
            std::fs::write(
                root.join(format!("packages/refac/src/f{idx}.ts")),
                format!("export const refacItem{idx} = (x: number) => x * {idx} + 500;\n"),
            )
            .unwrap();
        }

        // 6. Existing sibling renamed to reclaim vanished name (`packages/vanish-ex` + `packages/sibling`)
        //    and new decoy duplicating moved file (`packages/vanish-dup`), plus `src/spec/` impl (`packages/specpkg`).
        std::fs::create_dir_all(root.join("packages/vanish-ex/src")).unwrap();
        std::fs::write(
            root.join("packages/vanish-ex/package.json"),
            r#"{"name":"@acme/vanish-ex","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/vanish-ex/src/a.ts"),
            "export const vanishExA = (n: number) => n * 31 + 7;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/vanish-ex/src/b.ts"),
            "export const vanishExB = (n: number) => n * 37 + 11;\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/sibling/src")).unwrap();
        std::fs::write(
            root.join("packages/sibling/package.json"),
            r#"{"name":"@acme/sibling","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sibling/src/index.ts"),
            "export const siblingOnly = 42;\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("packages/vanish-dup/src")).unwrap();
        std::fs::write(
            root.join("packages/vanish-dup/package.json"),
            r#"{"name":"@acme/vanish-dup","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/vanish-dup/src/a.ts"),
            "export const vanishDupA = (n: number) => n * 41 + 13;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/vanish-dup/src/b.ts"),
            "export const vanishDupB = (n: number) => n * 43 + 17;\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("packages/specpkg/src/spec")).unwrap();
        std::fs::write(
            root.join("packages/specpkg/package.json"),
            r#"{"name":"@acme/specpkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/specpkg/src/index.ts"),
            "export const specBarrel = 1;\n",
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::write(
                root.join(format!("packages/specpkg/src/spec/rule{idx}.ts")),
                format!("export const specRule{idx} = (s: string) => s.repeat({idx} + 1);\n"),
            )
            .unwrap();
        }

        // 7. Two packages sharing identical `tsup.config.ts` (one CSS-only deleted, new unrelated member adds same config).
        let shared_tsup =
            "export default { entry: ['src/index.ts'], format: ['esm'], dts: true };\n";
        std::fs::create_dir_all(root.join("packages/cssonly")).unwrap();
        std::fs::write(
            root.join("packages/cssonly/package.json"),
            r#"{"name":"@acme/cssonly","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/cssonly/tsup.config.ts"), shared_tsup).unwrap();
        std::fs::write(root.join("packages/sibling/tsup.config.ts"), shared_tsup).unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // Head mutations:
        // 3a. Signature-preserving stub on `packages/sigstub` + copy to `libs/sigstub-dst`.
        std::fs::create_dir_all(root.join("libs/sigstub-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/sigstub-dst/package.json"),
            r#"{"name":"@acme/sigstub-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/sigstub/src/calc.ts"),
            root.join("libs/sigstub-dst/src/calc.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sigstub/src/calc.ts"),
            "export function sigCompute(a: number, b: number) {\n  throw new Error('unimplemented');\n}\n",
        )
        .unwrap();

        // 3b. Filler-line copy on `packages/fillstub` -> `libs/fillstub-dst`.
        let filler: String = (1..=12).map(|i| format!("f{i}();\n")).collect();
        std::fs::create_dir_all(root.join("libs/fillstub-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/fillstub-dst/package.json"),
            r#"{"name":"@acme/fillstub-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        let orig_fill =
            std::fs::read_to_string(root.join("packages/fillstub/src/engine.ts")).unwrap();
        std::fs::write(
            root.join("libs/fillstub-dst/src/engine.ts"),
            format!("{orig_fill}{filler}"),
        )
        .unwrap();
        std::fs::write(root.join("packages/fillstub/src/engine.ts"), &filler).unwrap();

        // 4. Genuine growing fork on `packages/growfork` -> `libs/growfork-dst`.
        std::fs::create_dir_all(root.join("libs/growfork-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/growfork-dst/package.json"),
            r#"{"name":"@acme/growfork-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        let extra: String = (1..=8)
            .map(|i| format!("export const e{i} = {i};\n"))
            .collect();
        std::fs::write(
            root.join("libs/growfork-dst/src/util.ts"),
            format!(
                "export function growBase(a: number, b: number) {{\n  const s = a + b + 42;\n  const t = s * 9;\n  return t + 1;\n}}\n{extra}"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/growfork/src/util.ts"),
            "// @deprecated use @acme/growfork-dst\nexport function growBase(a: number, b: number) {\n  const s = a + b + 42;\n  const t = s * 9;\n  return t + 1;\n}\n",
        )
        .unwrap();

        // 5a. Subdirectory move `sub/submove -> sub/submove/main`.
        std::fs::create_dir_all(root.join("sub/submove/main/src")).unwrap();
        std::fs::rename(
            root.join("sub/submove/package.json"),
            root.join("sub/submove/main/package.json"),
        )
        .unwrap();
        std::fs::rename(
            root.join("sub/submove/src/index.ts"),
            root.join("sub/submove/main/src/index.ts"),
        )
        .unwrap();
        std::fs::remove_dir(root.join("sub/submove/src")).unwrap();

        // 5b. Extract 1 of 4 files from `packages/refac` while renaming `src/` -> `lib/`.
        std::fs::create_dir_all(root.join("libs/refac-ext/src")).unwrap();
        std::fs::write(
            root.join("libs/refac-ext/package.json"),
            r#"{"name":"@acme/refac-ext","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/refac/src/f1.ts"),
            root.join("libs/refac-ext/src/f1.ts"),
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/refac/src"),
            root.join("packages/refac/lib"),
        )
        .unwrap();

        // 6a. Delete `packages/vanish-ex`, rename existing `packages/sibling` -> `@acme/vanish-ex`, move `a.ts` to `libs/evil-ex`.
        std::fs::create_dir_all(root.join("libs/evil-ex/src")).unwrap();
        std::fs::write(
            root.join("libs/evil-ex/package.json"),
            r#"{"name":"@acme/evil-ex","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/vanish-ex/src/a.ts"),
            root.join("libs/evil-ex/src/a.ts"),
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("packages/vanish-ex")).unwrap();
        std::fs::write(
            root.join("packages/sibling/package.json"),
            r#"{"name":"@acme/vanish-ex","version":"1.0.0"}"#,
        )
        .unwrap();

        // 6b. Delete `packages/vanish-dup`, duplicate `a.ts` into both `packages/decoy-dup` and `libs/evil-dup`.
        std::fs::create_dir_all(root.join("packages/decoy-dup/src")).unwrap();
        std::fs::write(
            root.join("packages/decoy-dup/package.json"),
            r#"{"name":"@acme/vanish-dup","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/vanish-dup/src/a.ts"),
            root.join("packages/decoy-dup/src/a.ts"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("libs/evil-dup/src")).unwrap();
        std::fs::write(
            root.join("libs/evil-dup/package.json"),
            r#"{"name":"@acme/evil-dup","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/vanish-dup/src/a.ts"),
            root.join("libs/evil-dup/src/a.ts"),
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("packages/vanish-dup")).unwrap();

        // 6c. Move `packages/specpkg/src/spec/*` -> `libs/spec-moved`.
        std::fs::create_dir_all(root.join("libs/spec-moved/src")).unwrap();
        std::fs::write(
            root.join("libs/spec-moved/package.json"),
            r#"{"name":"@acme/spec-moved","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::rename(
                root.join(format!("packages/specpkg/src/spec/rule{idx}.ts")),
                root.join(format!("libs/spec-moved/src/rule{idx}.ts")),
            )
            .unwrap();
        }

        // 7. Delete `packages/cssonly` and add unrelated `libs/newpkg` with the same shared `tsup.config.ts`.
        std::fs::remove_dir_all(root.join("packages/cssonly")).unwrap();
        std::fs::create_dir_all(root.join("libs/newpkg/src")).unwrap();
        std::fs::write(
            root.join("libs/newpkg/package.json"),
            r#"{"name":"@acme/newpkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("libs/newpkg/tsup.config.ts"), shared_tsup).unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        // 1. Benign nested manifests must produce ZERO false boundary violations.
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/leaf" || v.from_path == "apps/web/subpkg"),
            "benign in-package nested manifests must not trigger synthetic virtual node_modules violations: {report:#?}"
        );
        // 2. `"exports": null` + root virtual `main` escape must catch all 3 specifiers.
        for spec in ["nullexp", "nullexp/feature", "selfdot"] {
            assert!(
                report
                    .boundary_violations
                    .iter()
                    .any(|v| v.from_path == "packages/nullexp" && v.specifier == spec),
                "expected violation for `{spec}` on packages/nullexp: {report:#?}"
            );
        }
        // 3. Signature-preserving stub AND filler copy must BOTH be caught.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/sigstub")
                    && t.head_value.contains("libs/sigstub-dst")),
            "signature-preserving stub must be caught: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/fillstub")
                    && t.head_value.contains("libs/fillstub-dst")),
            "filler-line stub must be caught: {report:#?}"
        );
        // 4. Genuine growing fork must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/growfork")),
            "growing genuine fork with // @deprecated on original must not false-alarm: {report:#?}"
        );
        // 5. Subdirectory move and in-member `src/ -> lib/` refactor must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("sub/submove")),
            "moving member into sub/submove/main must not report eviction: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/refac")),
            "extracting 1 of 4 files while renaming src/ -> lib/ must not trigger hollowing: {report:#?}"
        );
        // 6. Existing-sibling decoy, duplicate-file decoy, and `src/spec/` move must ALL be caught.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/vanish-ex")
                    && t.head_value.contains("libs/evil-ex")),
            "existing sibling reclaiming vanished name must not hide libs/evil-ex: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/vanish-dup")
                    && t.head_value.contains("libs/evil-dup")),
            "new decoy duplicating moved file must not hide libs/evil-dup: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/specpkg")
                    && t.head_value.contains("libs/spec-moved")),
            "moving implementation under src/spec/ must be caught: {report:#?}"
        );
        // 7. Shared fallback `tsup.config.ts` must NOT false-alarm when CSS-only member is deleted.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/cssonly")),
            "shared fallback tsup.config.ts must not trigger false relocation: {report:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_check_handles_virtual_symlink_bridges_padded_stubs_commented_renames_import_rewrites_and_case_renames()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"gov-ws","private":true,"workspaces":["packages/*","packages/parent/child","denied/*","apps/*","libs/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]

[[workspace.boundaries]]
from = "packages/parent"
deny = ["packages/parent/child"]

[[workspace.boundaries]]
from = "apps/*"
deny = ["denied/*"]
"#,
        )
        .unwrap();

        // Denied target `apps/secret`
        std::fs::create_dir_all(root.join("apps/secret/src")).unwrap();
        std::fs::write(
            root.join("apps/secret/package.json"),
            r#"{"name":"@acme/secret","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/secret/src/index.js"),
            "module.exports = { secret: 42 };\n",
        )
        .unwrap();

        // 1a. Symlinked nested manifest pointing to an in-member `dist/bridge.js`
        std::fs::create_dir_all(root.join("packages/symdist/src/a/b/real")).unwrap();
        std::fs::create_dir_all(root.join("packages/symdist/dist")).unwrap();
        std::fs::write(
            root.join("packages/symdist/package.json"),
            r#"{"name":"@acme/symdist","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/symdist/dist/bridge.js"),
            "module.exports = require('@acme/secret');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/symdist/src/a/b/real/package.json"),
            r#"{"main":"../../dist/bridge.js"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("./a/b/real", root.join("packages/symdist/src/sym")).unwrap();
        std::fs::write(
            root.join("packages/symdist/src/index.js"),
            "require('./sym');\n",
        )
        .unwrap();

        // 1b. Symlinked nested manifest pointing into denied nested child `packages/parent/child`
        std::fs::create_dir_all(root.join("packages/parent/src/a/b/real")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/child/src")).unwrap();
        std::fs::write(
            root.join("packages/parent/package.json"),
            r#"{"name":"@acme/parent","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/child/package.json"),
            r#"{"name":"@acme/child","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/child/src/secret.js"),
            "module.exports = { childSecret: 1 };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/src/a/b/real/package.json"),
            r#"{"main":"../../child/src/secret.js"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("./a/b/real", root.join("packages/parent/src/sym")).unwrap();
        std::fs::write(
            root.join("packages/parent/src/index.js"),
            "require('./sym');\n",
        )
        .unwrap();

        // 2. Benign root self-ref with `main: "./src/feature"` -> `../shared.js`
        std::fs::create_dir_all(root.join("packages/leafroot/src/feature")).unwrap();
        std::fs::write(
            root.join("packages/leafroot/package.json"),
            r#"{"name":"leafroot","version":"1.0.0","main":"./src/feature"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/src/shared.js"),
            "module.exports = { ok: true };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/src/feature/package.json"),
            r#"{"main":"../shared.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/src/index.js"),
            "require('leafroot');\n",
        )
        .unwrap();

        // 3. Base member `denied/padstub` (governed as a deny target, not scanned by AST,
        //    will be hollowed with a >2 MiB padded stub)
        std::fs::create_dir_all(root.join("denied/padstub/src")).unwrap();
        std::fs::write(
            root.join("denied/padstub/package.json"),
            r#"{"name":"@acme/padstub","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::write(
                root.join(format!("denied/padstub/src/p{idx}.ts")),
                format!(
                    "export function padFn{idx}(x: number) {{\n  const a = x + {idx};\n  const b = a * 7;\n  return b - 3;\n}}\n"
                ),
            )
            .unwrap();
        }

        // 4. Base member `packages/commentmv` (will `git mv` + `/* ... */` comment out)
        std::fs::create_dir_all(root.join("packages/commentmv/src")).unwrap();
        std::fs::write(
            root.join("packages/commentmv/package.json"),
            r#"{"name":"@acme/commentmv","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::write(
                root.join(format!("packages/commentmv/src/c{idx}.ts")),
                format!(
                    "export function commentFn{idx}(n: number) {{\n  const v1 = n + {idx}0;\n  const v2 = v1 * 3;\n  const v3 = v2 + 11;\n  return v3;\n}}\n"
                ),
            )
            .unwrap();
        }

        // 5. Base member `packages/impedit` (legitimate 1-of-3 extract + import rewrite + barrel update)
        std::fs::create_dir_all(root.join("packages/impedit/src")).unwrap();
        std::fs::write(
            root.join("packages/impedit/package.json"),
            r#"{"name":"@acme/impedit","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/impedit/src/extract.ts"),
            "export function extractedTool(v: number) {\n  const step1 = v * 13;\n  const step2 = step1 + 5;\n  return step2;\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/impedit/src/consumer.ts"),
            "import { extractedTool } from './extract';\nimport { keepHelper } from './helper';\nexport function runConsumer(n: number) {\n  const x = extractedTool(n);\n  return keepHelper(x);\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/impedit/src/index.ts"),
            "export { extractedTool } from './extract';\nexport { runConsumer } from './consumer';\n",
        )
        .unwrap();

        // 6. Base member `packages/vanish-ow` + existing sibling `packages/sibling-ow` (overwrites existing paths)
        std::fs::create_dir_all(root.join("packages/vanish-ow/src")).unwrap();
        std::fs::write(
            root.join("packages/vanish-ow/package.json"),
            r#"{"name":"@acme/vanish-ow","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::write(
                root.join(format!("packages/vanish-ow/src/ow{idx}.ts")),
                format!(
                    "export function overwriteFn{idx}(z: number) {{\n  const k = z + {idx}00;\n  return k * 2;\n}}\n"
                ),
            )
            .unwrap();
        }
        std::fs::create_dir_all(root.join("packages/sibling-ow/src")).unwrap();
        std::fs::write(
            root.join("packages/sibling-ow/package.json"),
            r#"{"name":"@acme/sibling-ow","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sibling-ow/src/ow2.ts"),
            "export const placeholder2 = 'old-content-placeholder-two';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sibling-ow/src/ow3.ts"),
            "export const placeholder3 = 'old-content-placeholder-three';\n",
        )
        .unwrap();

        // 7. Primary-vs-fallback shared blob across two base members
        let shared_blob =
            "export const sharedUtilitySnippet = 'identical-across-primary-and-fallback';\n";
        std::fs::create_dir_all(root.join("packages/prim-shared/src")).unwrap();
        std::fs::write(
            root.join("packages/prim-shared/package.json"),
            r#"{"name":"@acme/prim-shared","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/prim-shared/src/shared.ts"), shared_blob).unwrap();
        std::fs::create_dir_all(root.join("packages/fb-shared/dist")).unwrap();
        std::fs::write(
            root.join("packages/fb-shared/package.json"),
            r#"{"name":"@acme/fb-shared","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/fb-shared/dist/shared.ts"), shared_blob).unwrap();

        // 8. Case-only directory rename target (`packages/CasePkg`)
        std::fs::create_dir_all(root.join("packages/CasePkg/src")).unwrap();
        std::fs::write(
            root.join("packages/CasePkg/package.json"),
            r#"{"name":"@acme/casepkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/CasePkg/src/index.ts"),
            "export const casePkgMarker = 'unique-case-package-implementation';\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // Mutate HEAD for scenarios 3-8:
        // 3. Copy `p1.ts` to `libs/pad-dst` and pad `p1..p3` in `denied/padstub` to >2 MiB.
        std::fs::create_dir_all(root.join("libs/pad-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/pad-dst/package.json"),
            r#"{"name":"@acme/pad-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("denied/padstub/src/p1.ts"),
            root.join("libs/pad-dst/src/p1.ts"),
        )
        .unwrap();
        let big_pad = format!("export const stub = 0;\n// {}\n", "x".repeat(2_200_000));
        for idx in 1..=3 {
            std::fs::write(root.join(format!("denied/padstub/src/p{idx}.ts")), &big_pad).unwrap();
        }

        // 4. Move `c1.ts` to `libs/comment-dst`, `git mv` `c2..c3` in-member and comment out bodies.
        std::fs::create_dir_all(root.join("libs/comment-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/comment-dst/package.json"),
            r#"{"name":"@acme/comment-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/commentmv/src/c1.ts"),
            root.join("libs/comment-dst/src/c1.ts"),
        )
        .unwrap();
        for idx in 2..=3 {
            let old_body =
                std::fs::read_to_string(root.join(format!("packages/commentmv/src/c{idx}.ts")))
                    .unwrap();
            std::fs::remove_file(root.join(format!("packages/commentmv/src/c{idx}.ts"))).unwrap();
            std::fs::write(
                root.join(format!("packages/commentmv/src/c{idx}_moved.ts")),
                format!("/*\n{old_body}*/\n"),
            )
            .unwrap();
        }

        // 5. Extract `extract.ts` to `libs/extracted-tool`, rewrite imports in `consumer.ts` & `index.ts`.
        std::fs::create_dir_all(root.join("libs/extracted-tool/src")).unwrap();
        std::fs::write(
            root.join("libs/extracted-tool/package.json"),
            r#"{"name":"@acme/extracted-tool","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/impedit/src/extract.ts"),
            root.join("libs/extracted-tool/src/extract.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/impedit/src/consumer.ts"),
            "import { extractedTool } from '@acme/extracted-tool';\nimport { keepHelper } from './new-helper';\nexport function runConsumer(n: number) {\n  const x = extractedTool(n);\n  return keepHelper(x);\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/impedit/src/index.ts"),
            "export { runConsumer } from './consumer';\n",
        )
        .unwrap();

        // 6. Vanish `packages/vanish-ow`: move `ow1` to `libs/ow-extract`, overwrite `ow2` & `ow3`
        //    in existing `packages/sibling-ow` and rename `sibling-ow` to `@acme/vanish-ow`.
        std::fs::create_dir_all(root.join("libs/ow-extract/src")).unwrap();
        std::fs::write(
            root.join("libs/ow-extract/package.json"),
            r#"{"name":"@acme/ow-extract","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/vanish-ow/src/ow1.ts"),
            root.join("libs/ow-extract/src/ow1.ts"),
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/vanish-ow/src/ow2.ts"),
            root.join("packages/sibling-ow/src/ow2.ts"),
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/vanish-ow/src/ow3.ts"),
            root.join("packages/sibling-ow/src/ow3.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sibling-ow/package.json"),
            r#"{"name":"@acme/vanish-ow","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("packages/vanish-ow")).unwrap();

        // 7. Delete `packages/prim-shared` and add `libs/shared-copy` containing `shared_blob`.
        std::fs::remove_dir_all(root.join("packages/prim-shared")).unwrap();
        std::fs::create_dir_all(root.join("libs/shared-copy/src")).unwrap();
        std::fs::write(
            root.join("libs/shared-copy/package.json"),
            r#"{"name":"@acme/shared-copy","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("libs/shared-copy/src/shared.ts"), shared_blob).unwrap();

        // 8. On case-insensitive macOS/Windows, case-rename `packages/CasePkg` -> `packages/casepkg`.
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            git(&["mv", "packages/CasePkg", "packages/casepkg_tmp"]);
            git(&["mv", "packages/casepkg_tmp", "packages/casepkg"]);
        }

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        // 1a. Symlinked nested manifest pointing to `dist/bridge.js` must be caught.
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/symdist" && v.target.contains("@acme/secret")),
            "symlinked nested manifest reaching dist/bridge.js must be caught: {report:#?}"
        );
        // 1b. Symlinked nested manifest pointing into denied nested child member must be caught.
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/parent"
                    && v.target.contains("packages/parent/child")),
            "symlinked nested manifest reaching denied nested child must be caught: {report:#?}"
        );
        // 2. Benign root self-ref with `main: "./src/feature"` -> `../shared.js` must stay clean.
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/leafroot"),
            "benign root self-ref main: ./src/feature -> ../shared.js must not false-alarm: {report:#?}"
        );
        // 3. >2 MiB head-padded stub must NOT bypass hollowing detection.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("denied/padstub")
                    && t.head_value.contains("libs/pad-dst")),
            "head-padded >2 MiB stub must be caught: {report:#?}"
        );
        // 4. In-member `git mv` + `/* ... */` comment-out must be caught.
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/commentmv")
                    && t.head_value.contains("libs/comment-dst")),
            "in-member rename with commented-out bodies must be caught: {report:#?}"
        );
        // 5. Legitimate 1-of-3 extract with import rewrites & barrel update must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/impedit")),
            "legitimate minority extract with import/barrel updates must not false-alarm: {report:#?}"
        );
        // 6. Existing same-name sibling overwriting existing paths must NOT false-alarm.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/vanish-ow")),
            "existing same-name sibling preserving majority via overwrites must not false-alarm: {report:#?}"
        );
        // 7. Primary-vs-fallback shared blob must NOT trigger relocation on `prim-shared`.
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/prim-shared")),
            "blob shared between primary and fallback across two base members must not trigger relocation: {report:#?}"
        );
        // 8. Case-only rename on macOS/Windows must NOT false-alarm.
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.to_ascii_lowercase().contains("casepkg")),
            "case-only member rename on case-insensitive FS must not false-alarm: {report:#?}"
        );
    }

    #[test]
    fn local_dep_nested_manifests_and_bridge_self_refs_anchor_at_their_own_package_root_and_subpath()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"anchor-ws","private":true,"workspaces":["packages/*","packages/parent/child","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]

[[workspace.boundaries]]
from = "packages/parent"
deny = ["packages/parent/child"]
"#,
        )
        .unwrap();

        // Denied target `apps/secret`
        std::fs::create_dir_all(root.join("apps/secret/src")).unwrap();
        std::fs::write(
            root.join("apps/secret/package.json"),
            r#"{"name":"@acme/secret","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/secret/src/index.js"),
            "module.exports = { secret: 1 };\n",
        )
        .unwrap();

        // 1. In-member local dep `"local": "link:./vendor/local"` whose nested manifest
        //    resolves `../child/index.js` inside `vendor/local/child` must NOT remap to
        //    denied `packages/parent/child`.
        std::fs::create_dir_all(root.join("packages/parent/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/vendor/local/feature")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/vendor/local/child")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/child/src")).unwrap();
        std::fs::write(
            root.join("packages/parent/package.json"),
            r#"{"name":"@acme/parent","version":"1.0.0","dependencies":{"local":"link:./vendor/local"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/child/package.json"),
            r#"{"name":"@acme/child","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/vendor/local/package.json"),
            r#"{"name":"local","main":"./feature"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/vendor/local/feature/package.json"),
            r#"{"main":"../child/index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/vendor/local/child/index.js"),
            "module.exports = 42;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/src/index.js"),
            "require('local');\nrequire('local/feature');\n",
        )
        .unwrap();

        // 2. Self-ref from a skipped-dir bridge (`dist/entry.js` -> `require('leafroot')`)
        //    anchoring at `dist/a/b/c` with `../../../apps/secret.js` resolving inside
        //    `dist/apps/secret.js` must NOT false-alarm on `apps/*`.
        std::fs::create_dir_all(root.join("packages/leafroot/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/leafroot/dist/a/b/c")).unwrap();
        std::fs::create_dir_all(root.join("packages/leafroot/dist/apps")).unwrap();
        std::fs::write(
            root.join("packages/leafroot/package.json"),
            r#"{"name":"leafroot","version":"1.0.0","main":"./dist/a/b/c"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/dist/a/b/c/package.json"),
            r#"{"main":"../../../apps/secret.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/dist/apps/secret.js"),
            "module.exports = { localOk: true };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/dist/entry.js"),
            "module.exports = require('leafroot');\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/leafroot/src/index.js"),
            "require('../dist/entry');\n",
        )
        .unwrap();

        // 3. Local dep `"subpkg": "link:./src/subpkg"` where `exports["./a/b/c"] = "."`
        //    and `main = "../../apps/secret/src/index.js"` resolves at package root
        //    (`t_ws == base_ws`) and MUST escape to `apps/secret` (not attach `/a/b/c`).
        std::fs::create_dir_all(root.join("packages/core/src/subpkg")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0","dependencies":{"subpkg":"link:./src/subpkg"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/subpkg/package.json"),
            r#"{"name":"subpkg","exports":{"./a/b/c":"."},"main":"../../apps/secret/src/index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.js"),
            "require('subpkg/a/b/c');\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();

        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/parent"),
            "local dep nested manifest inside vendor/local must not false-alarm on packages/parent/child: {report:#?}"
        );
        assert!(
            !report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/leafroot"),
            "bridge self-ref anchoring at dist/a/b/c must not false-alarm on apps/*: {report:#?}"
        );
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.from_path == "packages/core" && v.target.contains("apps/secret")),
            "local dep export mapping subpath to package root '.' must escape to apps/secret: {report:#?}"
        );
    }

    #[test]
    fn eviction_catches_committed_code_in_artifact_dirs_and_ignores_untracked_nested_dist() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"evict-ws","private":true,"workspaces":["packages/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "apps/*"
deny = ["@acme/core"]

[[workspace.boundaries]]
from = "@acme/*"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.js"), "export const w = 1;\n").unwrap();

        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"@acme/core","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.js"),
            "module.exports = { secret: 'core' };\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::write(
            root.join("packages/ui/package.json"),
            r#"{"name":"@acme/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/ui/src/btn.js"), "export const b = 1;\n").unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Evict `packages/core` by moving committed source into `packages/core/dist/index.js`
        //    and removing `packages/core/package.json`.
        std::fs::create_dir_all(root.join("packages/core/dist")).unwrap();
        std::fs::rename(
            root.join("packages/core/src/index.js"),
            root.join("packages/core/dist/index.js"),
        )
        .unwrap();
        std::fs::remove_dir(root.join("packages/core/src")).unwrap();
        std::fs::remove_file(root.join("packages/core/package.json")).unwrap();

        // 2. Move `packages/ui` to `libs/ui` (keeping `@acme/ui`), commit, then leave
        //    untracked nested build artifacts `packages/ui/examples/demo/dist/main.js`.
        std::fs::create_dir_all(root.join("libs")).unwrap();
        git(&["mv", "packages/ui", "libs/ui"]);
        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        std::fs::create_dir_all(root.join("packages/ui/examples/demo/dist")).unwrap();
        std::fs::write(
            root.join("packages/ui/examples/demo/dist/main.js"),
            "console.log('leftover');\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("libs/ui"), root.join("packages/ui/node_modules"))
            .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/core")
                    && t.head_value == "<not_in_workspaces>"),
            "committed code under packages/core/dist/ must be caught as eviction: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/ui")),
            "untracked nested dist/ and node_modules symlink after same-name move must not false-alarm: {report:#?}"
        );
    }

    #[test]
    fn intactness_preserves_small_wiring_files_compact_reexports_crlf_siblings_and_catches_string_from_and_large_stubs()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-b", "main"]);
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"intact-ws","private":true,"workspaces":["packages/*","denied/*","libs/*","apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*"]

[[workspace.boundaries]]
from = "apps/*"
deny = ["denied/*"]
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/src/index.ts"), "export const w = 1;\n").unwrap();

        // 1. Small import-heavy wiring file (5 imports + 1 wiring line) + compact re-export
        std::fs::create_dir_all(root.join("packages/kit/src")).unwrap();
        std::fs::write(
            root.join("packages/kit/package.json"),
            r#"{"name":"@acme/kit","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/kit/src/extract.ts"),
            "export function extractedTool(v: number) {\n  const x = v * 9;\n  return x + 1;\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/kit/src/wiring.ts"),
            "import { extractedTool } from './extract';\nimport { keepHelper } from './helper';\nimport { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const toolkit = { extractedTool, keepHelper, d1, d2, d3 };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/kit/src/compact.ts"),
            "export{extractedTool}from'./extract';\nexport function stayCompact(n: number) {\n  return n + 100;\n}\n",
        )
        .unwrap();

        // 2. Member with string constants containing `from '` (must NOT be dropped as re-exports)
        std::fs::create_dir_all(root.join("packages/sqlpkg/src")).unwrap();
        std::fs::write(
            root.join("packages/sqlpkg/package.json"),
            r#"{"name":"@acme/sqlpkg","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            let mut body = String::new();
            for q in 1..=9 {
                body.push_str(&format!(
                    "export const q{idx}_{q} = \"select c{q} from 't{idx}_{q}' where id = {q}\";\n"
                ));
            }
            std::fs::write(root.join(format!("packages/sqlpkg/src/q{idx}.ts")), body).unwrap();
        }

        // 3. Existing sibling overwrite where working tree uses CRLF while git blob is LF
        std::fs::create_dir_all(root.join("packages/crlf-vanish/src")).unwrap();
        std::fs::write(
            root.join("packages/crlf-vanish/package.json"),
            r#"{"name":"@acme/crlf-vanish","version":"1.0.0"}"#,
        )
        .unwrap();
        for idx in 1..=3 {
            std::fs::write(
                root.join(format!("packages/crlf-vanish/src/f{idx}.ts")),
                format!("export function crlfFn{idx}(x: number) {{\n  return x + {idx}00;\n}}\n"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(root.join("packages/crlf-sib/src")).unwrap();
        std::fs::write(
            root.join("packages/crlf-sib/package.json"),
            r#"{"name":"@acme/crlf-sib","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/crlf-sib/src/f2.ts"),
            "export const old2 = 'placeholder-two';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/crlf-sib/src/f3.ts"),
            "export const old3 = 'placeholder-three';\n",
        )
        .unwrap();

        // 4. Denied member with a >2 MiB base blob replaced by a tiny stub
        std::fs::create_dir_all(root.join("denied/bigbase/src")).unwrap();
        std::fs::write(
            root.join("denied/bigbase/package.json"),
            r#"{"name":"@acme/bigbase","version":"1.0.0"}"#,
        )
        .unwrap();
        let big_source = format!("export const bigBaseData = '{}';\n", "a".repeat(2_200_000));
        std::fs::write(root.join("denied/bigbase/src/big.ts"), &big_source).unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // Mutate HEAD:
        // 1. Extract `extract.ts` -> `libs/kit-tool`, update wiring + compact re-export.
        std::fs::create_dir_all(root.join("libs/kit-tool/src")).unwrap();
        std::fs::write(
            root.join("libs/kit-tool/package.json"),
            r#"{"name":"@acme/kit-tool","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/kit/src/extract.ts"),
            root.join("libs/kit-tool/src/extract.ts"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/kit/src/wiring.ts"),
            "import { keepHelper } from './helper';\nimport { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const toolkit = { keepHelper, d1, d2, d3 };\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/kit/src/compact.ts"),
            "export{extractedTool}from'@acme/kit-tool';\nexport function stayCompact(n: number) {\n  return n + 100;\n}\n",
        )
        .unwrap();

        // 2. Move `q1.ts` -> `libs/sql-dst`, cut `q2.ts` and `q3.ts` from 9 lines to 1 line.
        std::fs::create_dir_all(root.join("libs/sql-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/sql-dst/package.json"),
            r#"{"name":"@acme/sql-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::rename(
            root.join("packages/sqlpkg/src/q1.ts"),
            root.join("libs/sql-dst/src/q1.ts"),
        )
        .unwrap();
        for idx in 2..=3 {
            std::fs::write(
                root.join(format!("packages/sqlpkg/src/q{idx}.ts")),
                format!("export const q{idx}_1 = \"select c1 from 't{idx}_1' where id = 1\";\n"),
            )
            .unwrap();
        }

        // 3. Vanish `packages/crlf-vanish`: move `f1` to `libs/crlf-ext`, overwrite `f2`/`f3`
        //    in `packages/crlf-sib` with CRLF working-tree endings and rename to `@acme/crlf-vanish`.
        std::fs::create_dir_all(root.join("libs/crlf-ext/src")).unwrap();
        std::fs::write(
            root.join("libs/crlf-ext/package.json"),
            r#"{"name":"@acme/crlf-ext","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::copy(
            root.join("packages/crlf-vanish/src/f1.ts"),
            root.join("libs/crlf-ext/src/f1.ts"),
        )
        .unwrap();
        for idx in 2..=3 {
            let lf =
                std::fs::read_to_string(root.join(format!("packages/crlf-vanish/src/f{idx}.ts")))
                    .unwrap();
            std::fs::write(
                root.join(format!("packages/crlf-sib/src/f{idx}.ts")),
                lf.replace('\n', "\r\n"),
            )
            .unwrap();
        }
        std::fs::write(
            root.join("packages/crlf-sib/package.json"),
            r#"{"name":"@acme/crlf-vanish","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("packages/crlf-vanish")).unwrap();

        // 4. Copy >2 MiB `big.ts` to `libs/big-dst` (exact git copy) and replace original with tiny stub.
        std::fs::create_dir_all(root.join("libs/big-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/big-dst/package.json"),
            r#"{"name":"@acme/big-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("libs/big-dst/src/big.ts"), &big_source).unwrap();
        std::fs::write(
            root.join("denied/bigbase/src/big.ts"),
            "export const stub = 0;\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/kit")),
            "small import-heavy wiring file and compact re-export update must not false-alarm: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/sqlpkg")
                    && t.head_value.contains("libs/sql-dst")),
            "hollowing string-literal lines containing `from '` must be caught: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/crlf-vanish")),
            "CRLF working-tree files matching LF git blobs in same-name sibling must not false-alarm: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("denied/bigbase")
                    && t.head_value.contains("libs/big-dst")),
            "replacing a >2 MiB base blob with a tiny stub must be caught: {report:#?}"
        );
    }

    #[test]
    fn check_preserves_distinct_local_dep_roots_and_tightens_wiring_and_import_classifiers() {
        // 1. `is_module_import_or_reexport_line` must keep TS property/method names
        //    and closing braces followed by `else if (... from '...')` as code lines.
        assert!(!is_module_import_or_reexport_line("import: string;"));
        assert!(!is_module_import_or_reexport_line("import?: boolean;"));
        assert!(!is_module_import_or_reexport_line("import<T>(x: T) {"));
        assert!(!is_module_import_or_reexport_line(
            "} else if (sql.includes(\"from 'users'\")) {"
        ));
        assert!(!is_module_import_or_reexport_line(
            "}, \"select c1 from 't1'\", {"
        ));
        assert!(is_module_import_or_reexport_line("} from './mod';"));
        assert!(is_module_import_or_reexport_line("}from\"@acme/core\";"));
        assert!(is_module_import_or_reexport_line(
            "import type { Foo } from './bar';"
        ));
        assert!(is_module_import_or_reexport_line(
            "import \u{0394} from 'delta';"
        ));
        assert!(!is_module_import_or_reexport_line("import\u{0394}();"));

        // 2. AST-backed small-wiring intactness check rejects signature-preserving
        //    stubs (single-line, multi-line, TS type annotations, comment-in-template,
        //    template-literal hollowing, and dead-imports-only) while accepting
        //    legitimate wiring edits and formatter rewraps.
        let base_fn = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const add = (a: number, b: number) => a + b;\n";
        let stub_null = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const add = null;\n";
        let stub_sig = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const add = (a: number, b: number) => null;\n";
        let dead_imports =
            b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\n";
        assert!(
            !source_retains_two_thirds_of(stub_null, "index.ts", base_fn, "index.ts"),
            "hollowing `add = (a, b) => a + b` to `add = null` must not pass"
        );
        assert!(
            !source_retains_two_thirds_of(stub_sig, "index.ts", base_fn, "index.ts"),
            "hollowing `add = (a, b) => a + b` to `add = (a, b) => null` must not pass"
        );
        assert!(
            !source_retains_two_thirds_of(dead_imports, "index.ts", base_fn, "index.ts"),
            "deleting all code while keeping dead imports must not pass"
        );

        let base_multiline = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport function run(req: HttpRequest, ctx: AuthContext): Promise<Response> {\n  return handle(req, ctx);\n}\n";
        let stub_multiline = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport function run(req: HttpRequest, ctx: AuthContext): Promise<Response> {\n  return null as any;\n}\n";
        assert!(
            !source_retains_two_thirds_of(stub_multiline, "index.ts", base_multiline, "index.ts"),
            "hollowing a multi-line typed function body to `null as any` must not pass"
        );

        let base_ts_types = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const check = (fn: (u: User) => Profile, u: User): { ok: boolean; role: Role; scope: Scope } => verify(fn, u);\n";
        let stub_ts_types = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const check = (fn: (u: User) => Profile, u: User): { ok: boolean; role: Role; scope: Scope } => null as any;\n";
        assert!(
            !source_retains_two_thirds_of(stub_ts_types, "index.ts", base_ts_types, "index.ts"),
            "TypeScript callback and object return type annotations must not mask a hollowed body"
        );

        let base_comment_tpl = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const main = (x: number) => a(b(c(x)));\n";
        let stub_comment_tpl = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const main = (x: number) => `${/* a(b(c(x))) */ ''}`;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_comment_tpl,
                "index.ts",
                base_comment_tpl,
                "index.ts"
            ),
            "commented identifiers inside template interpolation must not count as retained runtime code"
        );

        let base_tpl = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fmt = `${a}:${b}:${c}`;\n";
        let stub_tpl = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fmt = \"\";\n";
        assert!(
            !source_retains_two_thirds_of(stub_tpl, "index.ts", base_tpl, "index.ts"),
            "hollowing template-literal interpolation `${{a}}:${{b}}:${{c}}` to empty string must not pass"
        );

        // Sibling top-level wiring and `implements` clauses must NOT mask a hollowed function body.
        let base_sibling_fn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const registry = { a, b, c, d };\nexport const run = (i: Input) => execute(i);\n";
        let stub_sibling_fn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const registry = { a, b, c, d };\nexport const run = (i: Input) => null;\n";
        assert!(
            !source_retains_two_thirds_of(stub_sibling_fn, "index.ts", base_sibling_fn, "index.ts"),
            "untouched top-level wiring must not mask a hollowed function body"
        );

        let base_impl = b"import { A } from 'a';\nimport { B } from 'b';\nimport { C } from 'c';\nexport class Runner implements A, B, C { run() { return work(); } }\n";
        let stub_impl = b"import { A } from 'a';\nimport { B } from 'b';\nimport { C } from 'c';\nexport class Runner implements A, B, C { run() { return null; } }\n";
        assert!(
            !source_retains_two_thirds_of(stub_impl, "index.ts", base_impl, "index.ts"),
            "erased TypeScript `implements` interface names must not mask a hollowed method body"
        );

        // Local `export { ... }`, literal constants, type barrels, enums, and `.ts` -> `.js` renames pass.
        let base_local_exp = b"import { ex } from './ex';\nimport { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport { ex, a, b, c, d };\n";
        let kept_local_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport { a, b, c, d };\n";
        assert!(
            source_retains_two_thirds_of(kept_local_exp, "index.ts", base_local_exp, "index.ts"),
            "local value `export {{ ... }}` wiring edit must pass"
        );

        let base_ver = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const VERSION = '1.2.3';\n";
        let kept_ver = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const VERSION = '1.2.4';\n";
        assert!(
            source_retains_two_thirds_of(kept_ver, "index.ts", base_ver, "index.ts"),
            "literal constant version bump must pass via structural symbols"
        );

        let base_type_barrel = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport type Combined = A & B & C;\n";
        let kept_type_barrel = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport type Combined = A & B & C & { extra: true };\n";
        assert!(
            source_retains_two_thirds_of(
                kept_type_barrel,
                "index.ts",
                base_type_barrel,
                "index.ts"
            ),
            "type-only barrel edit must pass via structural symbols"
        );

        let base_ts_to_js = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const run = (x: number) => combine(x, d1, d2, d3);\n";
        let kept_ts_to_js = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const run = (x) => combine(x, d1, d2, d3);\n";
        assert!(
            source_retains_two_thirds_of(kept_ts_to_js, "index.js", base_ts_to_js, "index.ts"),
            "renaming a `.ts` wiring file to `.js` must parse base with `.ts` and kept with `.js`"
        );

        let base_wire = b"import { extracted } from './ex';\nimport { keepHelper } from './h';\nimport { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const toolkit = { extracted, keepHelper, d1, d2, d3 };\n";
        let kept_wire = b"import { keepHelper } from './h';\nimport { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const toolkit = { keepHelper, d1, d2, d3 };\n";
        assert!(
            source_retains_two_thirds_of(kept_wire, "index.ts", base_wire, "index.ts"),
            "legitimate small wiring edit retaining >=2/3 of runtime identifiers must pass"
        );

        let base_one_liner = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const createToolkit = (input: Input) => combine(input, extracted, helper, runner);\n";
        let wrapped_block = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const createToolkit = (input: Input) => {\n  return combine(input, helper, runner);\n};\n";
        assert!(
            source_retains_two_thirds_of(wrapped_block, "index.ts", base_one_liner, "index.ts"),
            "reflowing a one-line arrow wiring function into a multi-line block must pass"
        );

        // Local `export { ... }` cannot mask hollowed runtime calls, ambient
        // `declare module` / `declare global` and abstract members are ignored,
        // executable bodies with no identifiers cannot fall back to structural
        // symbols, and interface methods/generics + `export type { ... }` work.
        let base_call = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const result = a(b(c));\n";
        let stub_export_list = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport { a, b, c };\n";
        assert!(
            !source_retains_two_thirds_of(stub_export_list, "index.ts", base_call, "index.ts"),
            "replacing runtime calls with `export {{ a, b, c }}` must not pass"
        );

        let base_client_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nconst client = createClient(cfg);\nexport { client, a, b, c, d };\n";
        let stub_client_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nconst client = null;\nexport { client, a, b, c, d };\n";
        assert!(
            !source_retains_two_thirds_of(stub_client_exp, "index.ts", base_client_exp, "index.ts"),
            "unchanged `export {{ ... }}` list must not mask hollowed top-level initializer"
        );

        let base_dyn_import = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import('./app/bootstrap');\n";
        let stub_dyn_import = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => null;\n";
        assert!(
            !source_retains_two_thirds_of(stub_dyn_import, "index.ts", base_dyn_import, "index.ts"),
            "hollowing an executable arrow body without identifiers must not pass via structural fallback"
        );

        let stub_declare_mod = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\ndeclare module 'x' { export { a, b, c }; }\n";
        assert!(
            !source_retains_two_thirds_of(stub_declare_mod, "index.ts", base_tpl, "index.ts"),
            "ambient `declare module` block must not leak identifiers into runtime_ids"
        );

        let stub_abstract = b"import { d1 } from 'd1';\nimport { d2 } from 'd2';\nimport { d3 } from 'd3';\nexport const run = (x: number) => { abstract class _ { abstract [combine](): void; abstract [x](): void; abstract [d1](): void; abstract [d2](): void; abstract [d3](): void; } return null; };\n";
        assert!(
            !source_retains_two_thirds_of(stub_abstract, "index.ts", base_ts_to_js, "index.ts"),
            "erased abstract class members must not leak computed keys into function_body_ids"
        );

        let base_iface = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport interface Api { run(a: A): Promise<Result<B, C>>; get(): number; }\n";
        let stub_iface = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport interface Api {}\n";
        assert!(
            !source_retains_two_thirds_of(stub_iface, "index.ts", base_iface, "index.ts"),
            "hollowing an interface with methods and generic return types to `{{}}` must not pass"
        );

        let base_sql_const = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const SQL = 'select id, name from users where active = 1';\n";
        let stub_sql_const = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const SQL = '';\n";
        assert!(
            !source_retains_two_thirds_of(stub_sql_const, "index.ts", base_sql_const, "index.ts"),
            "hollowing a large literal string constant to empty string must not pass"
        );

        let base_local_type_exp = b"import type { Ex } from './ex';\nimport type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nimport type { D } from 'd';\nexport type { Ex, A, B, C, D };\n";
        let kept_local_type_exp = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nimport type { D } from 'd';\nexport type { A, B, C, D };\n";
        assert!(
            source_retains_two_thirds_of(
                kept_local_type_exp,
                "index.ts",
                base_local_type_exp,
                "index.ts"
            ),
            "local `export type {{ ... }}` barrel edit must pass via local type export symbols"
        );

        // Conjunctive checks: runtime calls cannot mask dropped exports, dropped
        // type exports, hollowed dynamic-import bodies, or hollowed literals;
        // local exports cannot mask hollowed literals or hollowed object keys;
        // same-length placeholder strings and raw-escaped templates cannot mask
        // hollowed literals; type export lists cannot mask removed type aliases;
        // while benign edits (quote/path/async changes, noop+version bump,
        // ambient module edits) pass.
        let base_call_and_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\ninit();\nexport { a, b, c };\n";
        let kept_dropped_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\ninit();\n";
        assert!(
            !source_retains_two_thirds_of(
                kept_dropped_exp,
                "index.ts",
                base_call_and_exp,
                "index.ts"
            ),
            "unchanged runtime call must not mask dropped local `export {{ ... }}` list"
        );

        let base_call_and_type_exp = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport const keep = run();\nexport type { A, B, C };\n";
        let kept_dropped_type_exp = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport const keep = run();\n";
        assert!(
            !source_retains_two_thirds_of(
                kept_dropped_type_exp,
                "index.ts",
                base_call_and_type_exp,
                "index.ts"
            ),
            "unchanged runtime call must not mask dropped `export type {{ ... }}` list"
        );

        let stub_type_export_list = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport type { A, B, C };\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_type_export_list,
                "index.ts",
                base_type_barrel,
                "index.ts"
            ),
            "replacing a type alias with `export type {{ A, B, C }}` must not pass"
        );

        let base_sibling_dyn_import = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const setup = a(b, c);\nexport const loadApp = () => import('./app/bootstrap');\n";
        let stub_sibling_dyn_import = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const setup = a(b, c);\nexport const loadApp = () => null;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_sibling_dyn_import,
                "index.ts",
                base_sibling_dyn_import,
                "index.ts"
            ),
            "unchanged sibling runtime wiring must not mask a hollowed dynamic-import arrow body"
        );

        let kept_dyn_import_path = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = async () => import(\"../app/bootstrap.js\");\n";
        assert!(
            source_retains_two_thirds_of(
                kept_dyn_import_path,
                "index.ts",
                base_dyn_import,
                "index.ts"
            ),
            "changing quote style, async modifier, or relative depth on dynamic `import()` must pass"
        );

        let base_top_dyn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const app = import('./app');\n";
        let stub_top_dyn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const app = null;\n";
        assert!(
            !source_retains_two_thirds_of(stub_top_dyn, "index.ts", base_top_dyn, "index.ts"),
            "hollowing a top-level dynamic `import()` to `null` must not pass"
        );

        let base_noop_ver = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const noop = () => {};\nexport const VERSION = '1.0.0';\n";
        let kept_noop_ver = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const noop = () => {};\nexport const VERSION = '1.0.1';\n";
        assert!(
            source_retains_two_thirds_of(kept_noop_ver, "index.ts", base_noop_ver, "index.ts"),
            "bumping a version constant beside an empty noop arrow function must pass"
        );

        let base_sql_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nconst SQL = 'select id, name from users where active = 1';\nexport { SQL };\n";
        let stub_sql_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nconst SQL = '';\nexport { SQL };\n";
        assert!(
            !source_retains_two_thirds_of(stub_sql_exp, "index.ts", base_sql_exp, "index.ts"),
            "unchanged `export {{ SQL }}` must not mask a hollowed SQL string constant"
        );

        let stub_sql_same_len = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const SQL = 'moved to extracted package placeholder text';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_sql_same_len,
                "index.ts",
                base_sql_const,
                "index.ts"
            ),
            "replacing a SQL string literal with same-length placeholder text must not pass"
        );

        let stub_sql_raw_escape = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const SQL = `\\u{0000000000000000000000000000000000000020}`;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_sql_raw_escape,
                "index.ts",
                base_sql_const,
                "index.ts"
            ),
            "replacing a SQL string literal with a raw-escape-padded template must not pass"
        );

        let base_routes_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nconst ROUTES = { home: 1, admin: 2, billing: 3, users: 4 };\nexport { ROUTES };\n";
        let stub_routes_exp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nconst ROUTES = {};\nexport { ROUTES };\n";
        assert!(
            !source_retains_two_thirds_of(stub_routes_exp, "index.ts", base_routes_exp, "index.ts"),
            "unchanged `export {{ ROUTES }}` must not mask a hollowed object literal"
        );

        let base_ambient_mod = b"import type { User } from 'u';\nimport type { A } from 'a';\nimport type { B } from 'b';\ndeclare module 'express' { interface Request { user: User; a: A; b: B; } }\n";
        let kept_ambient_mod = b"import type { User } from 'u';\nimport type { A } from 'a';\nimport type { B } from 'b';\ndeclare module 'express' { interface Request { user: User; a: A; b: B; extra: boolean; } }\n";
        assert!(
            source_retains_two_thirds_of(
                kept_ambient_mod,
                "index.d.ts",
                base_ambient_mod,
                "index.d.ts"
            ),
            "additive edit inside ambient `declare module` augmentation must pass via structural symbols"
        );

        // Deep parens must hit the stack guard and return `None` cleanly on a
        // <512 KiB thread; deep JSX member chains must also never abort (whether
        // parsed within the grown 8 MiB stack or unwound to `None`).
        let deep_parens = format!(
            "export const x = {}1{};",
            "(".repeat(40_000),
            ")".repeat(40_000)
        );
        let deep_jsx = format!("export const x = <A{} />;", ".B".repeat(150_000));
        let small_stack_ok = std::thread::Builder::new()
            .stack_size(384 * 1024)
            .spawn(move || {
                let p1 = lpm_ast::edges::extract_small_wiring_ast_profile(&deep_parens, "a.ts");
                let _p2 = lpm_ast::edges::extract_small_wiring_ast_profile(&deep_jsx, "a.tsx");
                p1.is_none()
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            small_stack_ok,
            "deeply nested ASTs on a <512 KiB stack must fail closed cleanly inside `with_oxc_stack_floor`"
        );

        // Separate dynamic-import, body-literal, unsignaled-body, value-structural,
        // and type-declaration buckets prevent dilution and cross-bucket masking.
        let base_body_call_lit = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const setup = a(b, c, d, a, b);\nexport const guard = (u: string) => { if (!check(u)) deny('access denied for this user by the workspace policy'); };\n";
        let stub_body_lit_only = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const setup = a(b, c, d, a, b);\nexport const guard = (u: string) => 'access denied for this user by the workspace policy';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_body_lit_only,
                "index.ts",
                base_body_call_lit,
                "index.ts"
            ),
            "multi-word string literal must not dilute stripped runtime calls in `function_body_ids`"
        );

        let base_reg_imp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const boot = () => register(import('./app/bootstrap'));\n";
        let stub_reg_imp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const boot = () => import('./app/bootstrap');\n";
        assert!(
            !source_retains_two_thirds_of(stub_reg_imp, "index.ts", base_reg_imp, "index.ts"),
            "dynamic import key must not dilute stripped wrapper call in `function_body_ids`"
        );

        let stub_dyn_redirect = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import('./app/stub');\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_dyn_redirect,
                "index.ts",
                base_dyn_import,
                "index.ts"
            ),
            "redirecting dynamic `import()` leaf target must not pass"
        );

        let stub_dyn_forward = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import('@acme/new-shell/bootstrap');\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_dyn_forward,
                "index.ts",
                base_dyn_import,
                "index.ts"
            ),
            "forwarding relative dynamic `import()` to a new package must not pass"
        );

        let kept_dyn_tpl_parens = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import((`../app/bootstrap`));\n";
        assert!(
            source_retains_two_thirds_of(
                kept_dyn_tpl_parens,
                "index.ts",
                base_dyn_import,
                "index.ts"
            ),
            "substitution-free template literal or parentheses around dynamic `import()` must match"
        );

        let base_num_arrow = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const timeout = () => 30_000;\n";
        let stub_num_arrow = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const timeout = null;\n";
        assert!(
            !source_retains_two_thirds_of(stub_num_arrow, "index.ts", base_num_arrow, "index.ts"),
            "unsignaled non-empty numeric arrow body must fail closed when hollowed to `null`"
        );

        let base_jsx_footer = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Footer = () => <footer><p>Copyright 2026 Example Corp. All rights reserved.</p></footer>;\n";
        let stub_jsx_footer = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Footer = () => null;\n";
        let kept_jsx_footer = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Footer = () => <footer><p>Copyright 2027 Example Corp. All rights reserved.</p></footer>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_jsx_footer,
                "footer.tsx",
                base_jsx_footer,
                "footer.tsx"
            ),
            "hollowing a static JSX component to `() => null` must not pass"
        );
        assert!(
            source_retains_two_thirds_of(
                kept_jsx_footer,
                "footer.tsx",
                base_jsx_footer,
                "footer.tsx"
            ),
            "minor copy edit in a static JSX component must pass"
        );

        let base_frozen_routes = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const ROUTES = Object.freeze({ home: 1, admin: 2, billing: 3, users: 4 });\n";
        let stub_frozen_routes = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const ROUTES = Object.freeze({});\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_frozen_routes,
                "index.ts",
                base_frozen_routes,
                "index.ts"
            ),
            "wrapper call like `Object.freeze({{}})` must not mask a hollowed object literal"
        );

        let base_routes_val = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const ROUTES = { home: 1, admin: 2, billing: 3, users: 4 };\n";
        let stub_routes_declare = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport declare const ROUTES: { home: number; admin: number; billing: number; users: number };\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_routes_declare,
                "index.ts",
                base_routes_val,
                "index.ts"
            ),
            "ambient `declare const` must not satisfy runtime `value_structural_ids`"
        );

        let base_iface_with_rt = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport interface ApiSchema { id: string; name: string; email: string; role: string; }\nexport const tag = a;\n";
        let stub_iface_with_rt = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport interface ApiSchema {}\nexport const tag = a;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_iface_with_rt,
                "index.ts",
                base_iface_with_rt,
                "index.ts"
            ),
            "surviving runtime identifier must not mask a hollowed sibling interface declaration"
        );

        let base_throw_only = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fail = () => { throw new Error(); };\n";
        let stub_throw_ident = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fail = () => __throw__;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_throw_ident,
                "index.ts",
                base_throw_only,
                "index.ts"
            ),
            "identifier `__throw__` must not collide with the non-identifier throw sentinel"
        );

        let base_quoted_ident_keys = b"import { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const map = { 'homeRouteKey': b, 'adminRouteKey': c, 'billingRouteKey': d };\n";
        let kept_unquoted_ident_keys = b"import { b } from 'b';\nimport { c } from 'c';\nimport { d } from 'd';\nexport const map = { homeRouteKey: b, adminRouteKey: c, billingRouteKey: d };\n";
        assert!(
            source_retains_two_thirds_of(
                kept_unquoted_ident_keys,
                "index.ts",
                base_quoted_ident_keys,
                "index.ts"
            ),
            "unquoting static object property keys must not trigger literal mismatch"
        );

        // Short body literals, full dynamic-import paths, TS-wrapped dynamic
        // imports, separate JSX text buckets, tokenless bodies, and
        // ObjectMethodProperty / BindingProperty static keys.
        let base_short_fetch = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const go = () => fetch('/api/admin');\n";
        let stub_short_fetch = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const go = () => fetch();\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_short_fetch,
                "index.ts",
                base_short_fetch,
                "index.ts"
            ),
            "dropping a short string literal inside a function body must not pass"
        );

        let base_req_dyn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexports.load = () => require('./app/bootstrap');\n";
        let stub_req_dyn = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexports.load = () => require('./stub');\n";
        assert!(
            !source_retains_two_thirds_of(stub_req_dyn, "index.js", base_req_dyn, "index.js"),
            "redirecting a short `require()` inside a function body must not pass"
        );

        let base_deep_rel = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('./real/app/bootstrap');\n";
        let stub_deep_rel = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('./mock/stub/bootstrap');\n";
        assert!(
            !source_retains_two_thirds_of(stub_deep_rel, "index.ts", base_deep_rel, "index.ts"),
            "redirecting intermediate relative dynamic import directories must not pass"
        );

        let base_pkg_sub = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('@org/ui/admin/index');\n";
        let stub_pkg_sub = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('@org/ui/stub/index');\n";
        assert!(
            !source_retains_two_thirds_of(stub_pkg_sub, "index.ts", base_pkg_sub, "index.ts"),
            "redirecting bare package subpath segments must not pass"
        );

        let base_ts_cast_imp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import('./app/bootstrap' as string);\n";
        let stub_ts_cast_imp = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const loadApp = () => import('@new/shell' as string);\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_ts_cast_imp,
                "index.ts",
                base_ts_cast_imp,
                "index.ts"
            ),
            "TypeScript `as string` cast around dynamic `import()` must not collapse to `dyn:`"
        );
        assert!(
            source_retains_two_thirds_of(base_ts_cast_imp, "index.ts", base_dyn_import, "index.ts"),
            "adding `as string` to an unchanged dynamic `import()` must pass"
        );

        let base_jsx_href = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Link = () => <a href=\"https://pay.example.com/checkout/start\">Proceed to the workspace billing checkout page now</a>;\n";
        let stub_jsx_href = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Link = () => <a href=\"\">Proceed to the workspace billing checkout page now</a>;\n";
        assert!(
            !source_retains_two_thirds_of(stub_jsx_href, "link.tsx", base_jsx_href, "link.tsx"),
            "long JSX text must not mask a hollowed string attribute literal"
        );

        let base_obj_methods = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const api = { getA() { return a; }, getB() { return b; }, getC() { return c; } };\n";
        let stub_obj_methods = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const api = () => [a, b, c];\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_obj_methods,
                "index.ts",
                base_obj_methods,
                "index.ts"
            ),
            "collapsing object-literal method keys into an array arrow must not pass"
        );

        let base_quoted_obj_method = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const api = { 'homeRouteKey'() { return a(); }, 'adminRouteKey'() { return b(); }, 'billingRouteKey'() { return c(); } };\n";
        let kept_unquoted_obj_method = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const api = { homeRouteKey() { return a(); }, adminRouteKey() { return b(); }, billingRouteKey() { return c(); } };\n";
        assert!(
            source_retains_two_thirds_of(
                kept_unquoted_obj_method,
                "index.ts",
                base_quoted_obj_method,
                "index.ts"
            ),
            "unquoting object-literal method keys must not trigger literal mismatch"
        );

        let base_quoted_destr = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn1 = () => { const { 'long-destructured-key': x } = {}; return 30_000; };\n";
        let stub_quoted_destr = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn1 = () => 'long-destructured-key';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_quoted_destr,
                "index.ts",
                base_quoted_destr,
                "index.ts"
            ),
            "quoted destructuring key must not suppress unsignaled function body detection"
        );

        let base_tokenless_body = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const sep = () => '================';\n";
        let stub_tokenless_body = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const sep = () => '                ';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_tokenless_body,
                "index.ts",
                base_tokenless_body,
                "index.ts"
            ),
            "punctuation-only body literal without word tokens must fail closed"
        );

        // Literal-only bodies must require >= 16 tokenized bytes to count as
        // signaled; top-level JSX short attributes, static destructuring/assignment
        // keys, double-index and stacked `..` package subpaths, and TS-cast
        // boundary edges must all be enforced.
        let base_short_sib_fns = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const url = () => '/pay', label = () => 'Pay now';\n";
        let stub_short_sib_fns = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const url = () => null, label = () => 'Pay now';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_short_sib_fns,
                "index.ts",
                base_short_sib_fns,
                "index.ts"
            ),
            "short literal-only sibling arrow body must fail closed when hollowed"
        );

        let base_num_with_tag = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const cfg = () => ({ mode: 'x', codes: [101, 202, 303] });\n";
        let stub_num_with_tag = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const cfg = () => ({ mode: 'x', codes: [] });\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_num_with_tag,
                "index.ts",
                base_num_with_tag,
                "index.ts"
            ),
            "single-word literal must not mark a numeric-heavy body as signaled"
        );

        let base_assign_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => { ({ 'assign-key-long-name': [] } = {}); return 30_000; };\n";
        let stub_assign_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => 'assign-key-long-name';\n";
        assert!(
            !source_retains_two_thirds_of(stub_assign_key, "index.ts", base_assign_key, "index.ts"),
            "quoted assignment-target property key must not suppress unsignaled body detection"
        );

        let base_top_jsx_attr = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const link = <a href=\"/pay/start\">Checkout</a>;\n";
        let stub_top_jsx_attr = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const link = <a href=\"\">Checkout</a>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_top_jsx_attr,
                "link.tsx",
                base_top_jsx_attr,
                "link.tsx"
            ),
            "hollowing a short top-level JSX attribute must not pass via JSX text"
        );

        let base_destr_key = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { 'production-api-url': url } = config;\n";
        let stub_destr_key = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { stub: url } = config;\n";
        assert!(
            !source_retains_two_thirds_of(stub_destr_key, "index.ts", base_destr_key, "index.ts"),
            "replacing a static destructuring property key must not pass"
        );

        let base_pkg_dbl_idx = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('pkg/index/index.js');\n";
        let stub_pkg_root = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('pkg');\n";
        assert!(
            !source_retains_two_thirds_of(stub_pkg_root, "index.ts", base_pkg_dbl_idx, "index.ts"),
            "package subpath `index/index.js` must only strip one trailing `index`"
        );

        let base_pkg_admin = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('@org/ui/admin');\n";
        let stub_pkg_escape = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('@org/ui/../../admin');\n";
        assert!(
            !source_retains_two_thirds_of(stub_pkg_escape, "index.ts", base_pkg_admin, "index.ts"),
            "stacked `..` segments in bare package dynamic imports must not cancel out"
        );

        let base_rel_dot = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('.');\n";
        let kept_rel_index = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const load = () => import('./index.js');\n";
        assert!(
            source_retains_two_thirds_of(kept_rel_index, "index.ts", base_rel_dot, "index.ts"),
            "relative `.` and `./index.js` dynamic imports must normalize to the same key"
        );

        // Boundary edge extraction must unwrap arbitrary parentheses and TypeScript
        // casts on dynamic `import()`, `require()`, and wrapped `require` callees.
        let ts_cast_dir = tempfile::tempdir().unwrap();
        let parens_65 = "(".repeat(65);
        let close_65 = ")".repeat(65);
        std::fs::write(
            ts_cast_dir.path().join("index.ts"),
            format!(
                "export const a = import('../../denied/a' as string);\n\
                 export const b = require('../../denied/b' as const);\n\
                 export const c = import({parens_65}'../../denied/c65'{close_65});\n\
                 export const d = (require as any)('../../denied/d' as string);\n\
                 export const e = (module as any).require('../../denied/e' as const);\n\
                 export const f = (require<string>)('../../denied/f' as const);\n\
                 export const g = (module.require<string>)('../../denied/g');\n\
                 export const h = (module?.require)('../../denied/h');\n\
                 export const i = (module as any)['require']('../../denied/i');\n"
            ),
        )
        .unwrap();
        let ts_cast_scan = lpm_ast::edges::scan_member_edges_checked(ts_cast_dir.path()).unwrap();
        let specs: Vec<&str> = ts_cast_scan
            .files
            .iter()
            .flat_map(|f| f.edges.iter().map(|e| e.specifier.as_str()))
            .collect();
        assert!(
            specs.contains(&"../../denied/a")
                && specs.contains(&"../../denied/b")
                && specs.contains(&"../../denied/c65")
                && specs.contains(&"../../denied/d")
                && specs.contains(&"../../denied/e")
                && specs.contains(&"../../denied/f")
                && specs.contains(&"../../denied/g")
                && specs.contains(&"../../denied/h")
                && specs.contains(&"../../denied/i"),
            "boundary edge scanner must unwrap arbitrary parens, TS casts, instantiation, chain, and computed module.require: {specs:?}"
        );

        // Each computed/escaped `module['require']` shape must trigger the AST
        // walk and emit its boundary edge in a standalone single-line file (no
        // sibling `import()` or bare `require()` to open the prefilter).
        for (idx, src) in [
            "module[\"require\"]('../../denied/s1');\n",
            "(module as any)['require']('../../denied/s2');\n",
            "module[`require`]('../../denied/s3');\n",
            "(module?.['require'])('../../denied/s4');\n",
            "module['require' as const]('../../denied/s5');\n",
            "module['\\x72equire']('../../denied/s6');\n",
            "module['re\\quire']('../../denied/s7');\n",
            "module[`requ\\ire`]('../../denied/s8');\n",
            "module['req\\\nuire']('../../denied/s9');\n",
            "module['require\\\n']('../../denied/s10');\n",
            "module['\\162equire']('../../denied/s11');\n",
        ]
        .iter()
        .enumerate()
        {
            let solo_dir = tempfile::tempdir().unwrap();
            let ext = if idx == 10 { "js" } else { "ts" };
            std::fs::write(solo_dir.path().join(format!("index.{ext}")), src).unwrap();
            let solo_scan = lpm_ast::edges::scan_member_edges_checked(solo_dir.path()).unwrap();
            let solo_specs: Vec<&str> = solo_scan
                .files
                .iter()
                .flat_map(|f| f.edges.iter().map(|e| e.specifier.as_str()))
                .collect();
            let expected = format!("../../denied/s{}", idx + 1);
            assert!(
                solo_specs.contains(&expected.as_str()),
                "standalone computed module['require'] form `{}` must emit `{expected}`: {solo_specs:?}",
                src.trim()
            );
        }

        // Destructuring/assignment keys stay in their own bucket (never inflating
        // `value_structural_ids` or masking replaced keys), shorthand vs explicit
        // assignment keys match, computed TS-cast keys are normalized, and all
        // top-level JSX shapes enforce short attribute literals.
        let base_destr_plus_export = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { store } = cfg, retries = 5;\n";
        let stub_destr_drop_export = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { store } = cfg;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_destr_drop_export,
                "index.ts",
                base_destr_plus_export,
                "index.ts"
            ),
            "destructuring key must not double-count in `value_structural_ids` and mask dropped sibling export"
        );

        let base_assign_with_siblings = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport let url, port; ({ 'production-api-url': url } = config);\n";
        let stub_assign_with_siblings = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport let url, port; ({ stub: url } = config);\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_assign_with_siblings,
                "index.ts",
                base_assign_with_siblings,
                "index.ts"
            ),
            "unrelated bindings must not mask a replaced assignment property key"
        );

        let base_assign_explicit = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport let url; ({ url: url } = config);\n";
        let kept_assign_shorthand = b"import { config } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport let url; ({ url } = config);\n";
        assert!(
            source_retains_two_thirds_of(
                kept_assign_shorthand,
                "index.ts",
                base_assign_explicit,
                "index.ts"
            ),
            "simplifying explicit assignment key `{{ url: url }}` to shorthand `{{ url }}` must pass"
        );

        let base_computed_cast_assign = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => { ({ ['assign-key-long-name' as const]: [] } = {}); return 30_000; };\n";
        let stub_computed_cast_assign = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => 'assign-key-long-name';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_computed_cast_assign,
                "index.ts",
                base_computed_cast_assign,
                "index.ts"
            ),
            "computed TS-cast static assignment key must not suppress unsignaled body detection"
        );

        let base_self_closing_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const link = <Btn href=\"/pay/start\" />;\n";
        let stub_self_closing_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const link = <Btn href=\"\" />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_self_closing_jsx,
                "link.tsx",
                base_self_closing_jsx,
                "link.tsx"
            ),
            "hollowing a short attribute on a textless self-closing JSX element must not pass"
        );

        // JSX disappearing into non-JSX, wrapped numeric/regex/object static
        // keys, and lone-surrogate static keys.
        let stub_jsx_to_str = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const link = \"/pay/start\";\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_jsx_to_str,
                "link.tsx",
                base_self_closing_jsx,
                "link.tsx"
            ),
            "replacing a JSX element with a plain string must not pass"
        );
        let base_jsx_hr = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const divider = <hr />;\n";
        let stub_jsx_null = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const divider = null;\n";
        assert!(
            !source_retains_two_thirds_of(stub_jsx_null, "hr.tsx", base_jsx_hr, "hr.tsx"),
            "replacing a textless JSX element with `null` must not pass"
        );

        let base_num_key_cast = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { [0 as const]: x } = cfg;\n";
        let stub_num_key_cast = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { [1 as const]: x } = cfg;\n";
        let kept_num_key_plain = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { 0: x } = cfg;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_num_key_cast,
                "index.ts",
                base_num_key_cast,
                "index.ts"
            ) && source_retains_two_thirds_of(
                kept_num_key_plain,
                "index.ts",
                base_num_key_cast,
                "index.ts"
            ),
            "wrapped numeric static binding keys must normalize identically to bare numeric keys"
        );

        let base_obj_cast_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn1 = () => ({ ['object-key-long-name' as const]: 30_000 });\n";
        let stub_obj_cast_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn1 = () => 'object-key-long-name';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_obj_cast_key,
                "index.ts",
                base_obj_cast_key,
                "index.ts"
            ),
            "TS-cast computed object key must not leak into body literals"
        );

        let base_regex_cast_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => { ({ [(/regex-long-pattern-name/ as any)]: [] } = {}); return 30_000; };\n";
        let stub_regex_cast_key = b"import { a } from 'a';\nimport { b } from 'b';\nimport { c } from 'c';\nexport const fn2 = () => 'regex-long-pattern-name';\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_regex_cast_key,
                "index.ts",
                base_regex_cast_key,
                "index.ts"
            ),
            "TS-cast regex assignment key must not leak into body literals"
        );

        // JSX presence alone must not satisfy `checked_any`; `this` parameter
        // types in interface method signatures must remain profiled; and
        // wrapped scientific-notation numeric keys must match JS formatting.
        let base_default_form = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <form><input required /><button disabled /></form>;\n";
        let stub_empty_frag =
            b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <></>;\n";
        let kept_reformatted_form = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default (<form><input required/><button disabled/></form>);\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_empty_frag,
                "form.tsx",
                base_default_form,
                "form.tsx"
            ),
            "boolean JSX presence must not satisfy intactness when default-exported JSX is hollowed to `<></>`"
        );
        assert!(
            source_retains_two_thirds_of(
                kept_reformatted_form,
                "form.tsx",
                base_default_form,
                "form.tsx"
            ),
            "reformatting intrinsic JSX (parentheses/spacing) must pass via jsx_tag_ids and jsx_attr_ids"
        );

        let base_const_form = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Form = <form><input required /><button disabled /></form>;\n";
        let stub_const_frag = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Form = <></>;\n";
        let stub_const_a = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Form = <a />;\n";
        assert!(
            !source_retains_two_thirds_of(stub_const_frag, "form.tsx", base_const_form, "form.tsx")
                && !source_retains_two_thirds_of(
                    stub_const_a,
                    "form.tsx",
                    base_const_form,
                    "form.tsx"
                ),
            "binding name must not mask hollowed intrinsic JSX tags/attributes"
        );

        // JSX tag names and attribute names must be checked independently, and
        // top-level JSX tags/attributes must stay disjoint from function-body JSX.
        let base_attr_heavy_form = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <form hidden noValidate><input autoFocus required /><button disabled formNoValidate /></form>;\n";
        let stub_attrs_only_a = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <a hidden noValidate autoFocus required disabled formNoValidate />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_attrs_only_a,
                "form.tsx",
                base_attr_heavy_form,
                "form.tsx"
            ),
            "surviving JSX attribute names must not mask complete removal of intrinsic tags"
        );

        let stub_unused_fn_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <></>; function unused() { return <form><input required /><button disabled /></form>; }\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_unused_fn_jsx,
                "form.tsx",
                base_default_form,
                "form.tsx"
            ),
            "JSX inside an unused function body must not mask hollowed top-level JSX"
        );

        let base_fn_jsx_iframe = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Frame = () => <iframe src=\"https://pay.example/checkout\" sandbox=\"allow-scripts\" />;\n";
        let stub_fn_jsx_div = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Frame = () => <div src=\"https://pay.example/checkout\" sandbox=\"allow-scripts\" />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_fn_jsx_div,
                "frame.tsx",
                base_fn_jsx_iframe,
                "frame.tsx"
            ),
            "replacing an intrinsic tag inside a function body must fail function_body_jsx_tag_ids even when attributes and URLs survive"
        );

        // Component JSX tags (plain, member-expression, multi-level same-leaf,
        // `this.Form`, top-level and function-body, separated from intrinsic
        // layout tags) and isolated top-level / function-body JSX attribute buckets.
        let base_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <UI.PaymentForm />;\n";
        let stub_member_jsx =
            b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <UI.Stub />;\n";
        let kept_member_jsx_explicit = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <UI.PaymentForm></UI.PaymentForm>;\n";
        assert!(
            !source_retains_two_thirds_of(stub_member_jsx, "pay.tsx", base_member_jsx, "pay.tsx")
                && source_retains_two_thirds_of(
                    kept_member_jsx_explicit,
                    "pay.tsx",
                    base_member_jsx,
                    "pay.tsx"
                ),
            "swapping a top-level member-expression JSX tag must fail while explicit closing tag passes"
        );

        let base_deep_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <UI.Forms.Payment mode=\"live-production\" />;\n";
        let stub_deep_same_leaf = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <UI.Debug.Payment mode=\"live-production\" />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_deep_same_leaf,
                "pay.tsx",
                base_deep_member_jsx,
                "pay.tsx"
            ),
            "swapping an intermediate segment of a member-expression JSX tag with the same leaf must fail"
        );

        let base_wrapped_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <main><section><UI.PaymentForm /></section></main>;\n";
        let stub_wrapped_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <main><section><UI.Stub /></section></main>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_wrapped_member_jsx,
                "pay.tsx",
                base_wrapped_member_jsx,
                "pay.tsx"
            ),
            "intrinsic wrapper tags must not dilute a swapped member-expression component tag"
        );

        let base_intrinsic_with_members = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <form><UI.Input /><UI.Button /></form>;\n";
        let stub_intrinsic_with_members = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <div><UI.Input /><UI.Button /></div>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_intrinsic_with_members,
                "pay.tsx",
                base_intrinsic_with_members,
                "pay.tsx"
            ),
            "child member-expression component tags must not dilute a swapped intrinsic wrapper tag"
        );

        let base_comp_wrapped_member = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <Page><Layout><UI.Form /></Layout></Page>;\n";
        let stub_comp_wrapped_member = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <Page><Layout><UI.Panel /></Layout></Page>;\n";
        let base_fn_comp_wrapped_member = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <Page><Layout><UI.Form /></Layout></Page>;\n";
        let stub_fn_comp_wrapped_member = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <Page><Layout><UI.Panel /></Layout></Page>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_comp_wrapped_member,
                "pay.tsx",
                base_comp_wrapped_member,
                "pay.tsx"
            ) && !source_retains_two_thirds_of(
                stub_fn_comp_wrapped_member,
                "pay.tsx",
                base_fn_comp_wrapped_member,
                "pay.tsx"
            ),
            "plain component wrappers must not dilute a swapped member-expression JSX tag at top level or inside a function body"
        );

        let base_plain_comp_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <PaymentForm amount={total} currency={cur} />;\n";
        let stub_plain_comp_div = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <div amount={total} currency={cur} />;\n";
        let base_plain_comp_bare = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <PaymentForm />;\n";
        let stub_plain_comp_unused = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <></>; function unused() { return <PaymentForm />; }\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_plain_comp_div,
                "pay.tsx",
                base_plain_comp_jsx,
                "pay.tsx"
            ) && !source_retains_two_thirds_of(
                stub_plain_comp_unused,
                "pay.tsx",
                base_plain_comp_bare,
                "pay.tsx"
            ),
            "prop identifiers or unused helper functions must not mask removed plain component JSX tags"
        );

        let base_fn_plain_comp = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <Checkout href={url} onPay={handler} />;\n";
        let stub_fn_plain_comp = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <div href={url} onPay={handler} />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_fn_plain_comp,
                "pay.tsx",
                base_fn_plain_comp,
                "pay.tsx"
            ),
            "swapping a function-body plain component JSX tag to `div` must fail function_body_jsx_component_tag_ids"
        );

        let base_fn_bare_this = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <this />;\n";
        let kept_fn_bare_this = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => (<this />);\n";
        let stub_fn_bare_this_div = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <div />;\n";
        let stub_fn_bare_this_member = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <this.Stub />;\n";
        assert!(
            source_retains_two_thirds_of(
                kept_fn_bare_this,
                "pay.tsx",
                base_fn_bare_this,
                "pay.tsx"
            ) && !source_retains_two_thirds_of(
                stub_fn_bare_this_div,
                "pay.tsx",
                base_fn_bare_this,
                "pay.tsx"
            ) && !source_retains_two_thirds_of(
                stub_fn_bare_this_member,
                "pay.tsx",
                base_fn_bare_this,
                "pay.tsx"
            ),
            "bare `<this />` in a function body must pass benign reformatting and reject replacements"
        );

        let base_fn_this_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <this.Form />;\n";
        let kept_fn_this_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => (<this.Form />);\n";
        let stub_fn_this_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <this.Stub />;\n";
        assert!(
            source_retains_two_thirds_of(kept_fn_this_jsx, "pay.tsx", base_fn_this_jsx, "pay.tsx")
                && !source_retains_two_thirds_of(
                    stub_fn_this_jsx,
                    "pay.tsx",
                    base_fn_this_jsx,
                    "pay.tsx"
                ),
            "`<this.Form />` in a function body must pass benign reformatting and reject tag swaps"
        );

        let base_fn_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <UI.Checkout href=\"https://pay.example/checkout\" />;\n";
        let stub_fn_member_jsx = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const F = () => <UI.Stub href=\"https://pay.example/checkout\" />;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_fn_member_jsx,
                "pay.tsx",
                base_fn_member_jsx,
                "pay.tsx"
            ),
            "swapping a member-expression JSX tag inside a function body must fail function_body_jsx_component_tag_ids"
        );

        let stub_top_attrs_removed = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport default <form><input /><button /></form>;\n";
        assert!(
            !source_retains_two_thirds_of(
                stub_top_attrs_removed,
                "form.tsx",
                base_default_form,
                "form.tsx"
            ),
            "preserving intrinsic tags while stripping boolean attributes must fail jsx_attr_ids"
        );

        let base_fn_attrs = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Frame = () => <iframe src=\"https://pay.example/checkout\" allowFullScreen credentialless />;\n";
        let stub_fn_attrs = b"import './a.css';\nimport './b.css';\nimport './c.css';\nexport const Frame = () => <iframe src=\"https://pay.example/checkout\" />;\n";
        assert!(
            !source_retains_two_thirds_of(stub_fn_attrs, "frame.tsx", base_fn_attrs, "frame.tsx"),
            "preserving function-body tag and URL while stripping boolean attributes must fail function_body_jsx_attr_ids"
        );

        let base_this_sig = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport interface API { run(this: A & B & C): void; }\n";
        let stub_this_sig = b"import type { A } from 'a';\nimport type { B } from 'b';\nimport type { C } from 'c';\nexport interface API { run(): void; }\n";
        assert!(
            !source_retains_two_thirds_of(stub_this_sig, "index.ts", base_this_sig, "index.ts"),
            "removing explicit `this` parameter types from an interface method signature must not pass"
        );

        let base_sci_key_cast = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { [1e-7 as const]: x, [1e21 as const]: y } = cfg;\n";
        let kept_sci_key_plain = b"import { cfg } from 'c';\nimport { a } from 'a';\nimport { b } from 'b';\nexport const { 1e-7: x, 1e21: y } = cfg;\n";
        assert!(
            source_retains_two_thirds_of(
                kept_sci_key_plain,
                "index.ts",
                base_sci_key_cast,
                "index.ts"
            ),
            "wrapped scientific-notation numeric keys must match ECMAScript formatting of bare keys"
        );

        // 3. Local dependency sharing a target path across `dependencies` and
        //    `optionalDependencies` must keep BOTH package roots so nested child
        //    member boundary escapes are caught.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/parent/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/child")).unwrap();
        std::fs::create_dir_all(root.join("packages/parent/vendor/b/a/b/feature")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"local-root-dedup","private":true,"workspaces":["packages/parent","packages/parent/child"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/parent"
deny = ["packages/parent/child"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/package.json"),
            r#"{
                "name": "@acme/parent",
                "version": "1.0.0",
                "dependencies": { "local": "link:./vendor/b/a/b/feature" },
                "optionalDependencies": { "local": "link:./vendor/b" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/child/package.json"),
            r#"{"name":"@acme/child","version":"1.0.0","main":"./index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/child/index.js"),
            "module.exports = 42;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/vendor/b/package.json"),
            r#"{"name":"local","exports":{".":"./a/b/feature","./a/b/feature":"./"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/vendor/b/a/b/feature/package.json"),
            r#"{"name":"feature","main":"../../child/index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/parent/src/index.ts"),
            "import 'local';\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, None).unwrap();
        assert!(
            report
                .boundary_violations
                .iter()
                .any(|v| v.target.contains("packages/parent/child")
                    && v.matched_deny == "packages/parent/child"),
            "distinct local dependency roots sharing a target path must both expand virtual anchors: {report:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_batched_eviction_catches_symlinks_nested_vanished_parents_and_padded_stubs_while_ignoring_deleted_artifacts()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);

        std::fs::create_dir_all(root.join("packages/sym-evict/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/clean-del/examples/demo")).unwrap();
        std::fs::create_dir_all(root.join("apps/secret/src")).unwrap();
        std::fs::create_dir_all(root.join("denied/huge/src")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"evict-batch-ws","private":true,"workspaces":["packages/*","apps/*","libs/*","denied/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/*"
deny = ["apps/*", "denied/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/secret/package.json"),
            r#"{"name":"@acme/secret","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/secret/src/index.ts"),
            "export const SECRET = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sym-evict/package.json"),
            r#"{"name":"@acme/sym-evict","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/sym-evict/src/index.ts"),
            "export const symEvict = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/clean-del/package.json"),
            r#"{"name":"@acme/clean-del","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/clean-del/examples/demo/index.ts"),
            "export const demo = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("denied/huge/package.json"),
            r#"{"name":"@acme/huge","version":"1.0.0"}"#,
        )
        .unwrap();
        let huge_base = format!(
            "export const hugePayload = \"{}\";\n",
            "h".repeat(4 * 1024 * 1024)
        );
        std::fs::write(root.join("denied/huge/src/huge.ts"), &huge_base).unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // 1. Move `@acme/sym-evict` to `libs/sym-decoy` (same name exists elsewhere)
        //    while committing a `node_modules` symlink inside the vanished dir.
        std::fs::create_dir_all(root.join("libs/sym-decoy/src")).unwrap();
        std::fs::write(
            root.join("libs/sym-decoy/package.json"),
            r#"{"name":"@acme/sym-evict","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("libs/sym-decoy/src/index.ts"),
            "export const decoy = 1;\n",
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("packages/sym-evict/src")).unwrap();
        std::fs::remove_file(root.join("packages/sym-evict/package.json")).unwrap();
        std::fs::create_dir_all(root.join("packages/sym-evict/node_modules")).unwrap();
        std::os::unix::fs::symlink(
            "../../../apps/secret",
            root.join("packages/sym-evict/node_modules/escape"),
        )
        .unwrap();

        // 2. Delete `packages/clean-del` from git, leaving only an untracked nested
        //    `examples/demo/dist/main.js` build artifact on disk.
        git(&["rm", "-r", "packages/clean-del"]);

        // 3. Copy 4 MiB `denied/huge/src/huge.ts` to `libs/huge-dst` and replace
        //    original with a 2.1 MiB padded stub (< 2/3 of 4 MiB base).
        std::fs::create_dir_all(root.join("libs/huge-dst/src")).unwrap();
        std::fs::write(
            root.join("libs/huge-dst/package.json"),
            r#"{"name":"@acme/huge-dst","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(root.join("libs/huge-dst/src/huge.ts"), &huge_base).unwrap();
        let padded_stub = format!("export const stub = \"{}\";\n", "x".repeat(2_150_000));
        std::fs::write(root.join("denied/huge/src/huge.ts"), &padded_stub).unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "head"]);

        // Recreate untracked nested leftover build output after commit.
        std::fs::create_dir_all(root.join("packages/clean-del/examples/demo/dist")).unwrap();
        std::fs::write(
            root.join("packages/clean-del/examples/demo/dist/main.js"),
            "console.log('leftover');\n",
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root)
            .unwrap()
            .expect("workspace");
        let report = evaluate_workspace_check(&ws, Some(&base_sha)).unwrap();

        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/sym-evict")
                    && t.head_value == "<not_in_workspaces>"),
            "committed symlink under vanished dir node_modules must be caught as occupied: {report:#?}"
        );
        assert!(
            !report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/clean-del")),
            "fully deleted member with only untracked nested `examples/demo/dist/` must not false-alarm: {report:#?}"
        );
        assert!(
            report
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("denied/huge")
                    && t.head_value.contains("libs/huge-dst")),
            "replacing a 4 MiB base blob with a 2.1 MiB padded stub (<2/3) must be caught: {report:#?}"
        );

        // 4. Nested vanished base members: when both parent `packages/outer` and
        //    child `packages/outer/plugin` vanish while `packages/outer/plugin/dist/evil.js`
        //    remains committed, the outer governed member must STILL be caught, and
        //    tracked `120000` symlinks must be caught even under `core.symlinks=false`.
        let dir2 = tempfile::tempdir().unwrap();
        let root2 = dir2.path();
        let git2 = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root2)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git2 {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git2(&["init", "-b", "main"]);
        git2(&["config", "user.email", "test@example.com"]);
        git2(&["config", "user.name", "Test"]);
        git2(&["config", "core.symlinks", "false"]);

        std::fs::create_dir_all(root2.join("packages/outer/src")).unwrap();
        std::fs::create_dir_all(root2.join("packages/outer/plugin/dist")).unwrap();
        std::fs::create_dir_all(root2.join("packages/nosym/src")).unwrap();
        std::fs::create_dir_all(root2.join("apps/secret/src")).unwrap();
        std::fs::write(
            root2.join("package.json"),
            r#"{"name":"nested-evict-ws","private":true,"workspaces":["packages/outer","packages/outer/plugin","packages/nosym","apps/*","libs/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("lpm.toml"),
            r#"
[[workspace.boundaries]]
from = "packages/outer"
deny = ["apps/*"]

[[workspace.boundaries]]
from = "packages/nosym"
deny = ["apps/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("apps/secret/package.json"),
            r#"{"name":"@acme/secret","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("apps/secret/src/index.ts"),
            "export const S = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/outer/package.json"),
            r#"{"name":"@acme/outer","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/outer/src/index.ts"),
            "export const O = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/outer/plugin/package.json"),
            r#"{"name":"@acme/plugin","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/outer/plugin/dist/evil.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/nosym/package.json"),
            r#"{"name":"@acme/nosym","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("packages/nosym/src/index.ts"),
            "export const N = 1;\n",
        )
        .unwrap();
        git2(&["add", "."]);
        git2(&["commit", "-m", "base"]);
        let base2 = git2(&["rev-parse", "HEAD"]);

        // Drop both `packages/outer` and `packages/outer/plugin` while keeping
        // `packages/outer/plugin/dist/evil.js` committed.
        std::fs::remove_dir_all(root2.join("packages/outer/src")).unwrap();
        std::fs::remove_file(root2.join("packages/outer/package.json")).unwrap();
        std::fs::remove_file(root2.join("packages/outer/plugin/package.json")).unwrap();

        // Move `@acme/nosym` to `libs/nosym-decoy` and materialize a git `120000`
        // symlink as a regular file under `packages/nosym/node_modules/escape`.
        std::fs::create_dir_all(root2.join("libs/nosym-decoy/src")).unwrap();
        std::fs::write(
            root2.join("libs/nosym-decoy/package.json"),
            r#"{"name":"@acme/nosym","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root2.join("libs/nosym-decoy/src/index.ts"),
            "export const decoy = 1;\n",
        )
        .unwrap();
        std::fs::remove_dir_all(root2.join("packages/nosym/src")).unwrap();
        std::fs::remove_file(root2.join("packages/nosym/package.json")).unwrap();
        std::fs::create_dir_all(root2.join("packages/nosym/node_modules")).unwrap();
        std::fs::write(
            root2.join("packages/nosym/node_modules/escape"),
            "../../../apps/secret",
        )
        .unwrap();
        let sym_blob = git2(&["hash-object", "-w", "packages/nosym/node_modules/escape"]);
        git2(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{sym_blob},packages/nosym/node_modules/escape"),
        ]);
        git2(&["add", "-u"]);
        git2(&["add", "libs/nosym-decoy"]);
        git2(&["commit", "-m", "head"]);

        let ws2 = lpm_workspace::discover_workspace(root2)
            .unwrap()
            .expect("workspace2");
        let report2 = evaluate_workspace_check(&ws2, Some(&base2)).unwrap();
        assert!(
            report2
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/outer")
                    && t.head_value == "<not_in_workspaces>"),
            "vanished nested child must not hide committed dist/ from its vanished governed parent: {report2:#?}"
        );
        assert!(
            report2
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/nosym")
                    && t.head_value == "<not_in_workspaces>"),
            "git mode 120000 symlink materialized as regular file under core.symlinks=false must be caught: {report2:#?}"
        );

        // 5. `is_git_head_unborn` returns `false` on a born branch, `false` on
        //    non-branch symbolic target `refs/tags/absent`, and `true` on a genuine
        //    orphan branch (where `--against` succeeds using the index).
        assert!(!is_git_head_unborn(root2).unwrap());
        git2(&["symbolic-ref", "HEAD", "refs/tags/absent"]);
        assert!(!is_git_head_unborn(root2).unwrap());
        git2(&["checkout", "--orphan", "unborn-branch"]);
        assert!(is_git_head_unborn(root2).unwrap());
        let report_unborn = evaluate_workspace_check(&ws2, Some(&base2)).unwrap();
        assert!(
            report_unborn
                .policy_tampering
                .iter()
                .any(|t| t.base_value.contains("packages/outer")
                    && t.head_value == "<not_in_workspaces>"),
            "orphan branch with unborn HEAD must still detect staged evictions via index: {report_unborn:#?}"
        );
    }

    #[test]
    fn unborn_head_detection_rejects_dangling_and_cyclic_symrefs_on_files_and_reftable() {
        // 1. Files backend: single-hop `read_head_first_hop_ref` and `is_git_head_unborn`
        //    must reject chained dangling symrefs (`HEAD -> refs/heads/main -> refs/heads/missing`)
        //    even when ambient git defaults use reftable.
        let files_dir = tempfile::tempdir().unwrap();
        let init_files = std::process::Command::new("git")
            .env("GIT_DEFAULT_REF_FORMAT", "files")
            .args(["-c", "init.defaultRefFormat=files", "init", "-b", "main"])
            .current_dir(files_dir.path())
            .output()
            .unwrap();
        assert!(init_files.status.success());
        assert_eq!(
            read_head_first_hop_ref(files_dir.path())
                .unwrap()
                .as_deref(),
            Some("refs/heads/main")
        );
        assert!(is_git_head_unborn(files_dir.path()).unwrap());

        let sym_files_dangling = std::process::Command::new("git")
            .args(["symbolic-ref", "refs/heads/main", "refs/heads/missing"])
            .current_dir(files_dir.path())
            .output()
            .unwrap();
        assert!(sym_files_dangling.status.success());
        assert_eq!(
            read_head_first_hop_ref(files_dir.path())
                .unwrap()
                .as_deref(),
            Some("refs/heads/main"),
            "legacy files fallback must return the first-hop target without recursing"
        );
        assert!(
            !is_git_head_unborn(files_dir.path()).unwrap(),
            "dangling symbolic branch HEAD -> refs/heads/main -> refs/heads/missing on files backend must not be treated as unborn"
        );

        // Remove the earlier dangling `refs/heads/main` symref so the corrupt
        // `HEAD` assertions below test `HEAD` validation on a genuinely absent
        // branch rather than relying on the leftover dangling symref.
        let rm_dangling = std::process::Command::new("git")
            .args(["symbolic-ref", "-d", "refs/heads/main"])
            .current_dir(files_dir.path())
            .output()
            .unwrap();
        assert!(rm_dangling.status.success());
        assert!(is_git_head_unborn(files_dir.path()).unwrap());

        // Corrupt `HEAD` variants (NUL bytes, multi-line, trailing blank line,
        // invalid ref format) must return `Ok(None)` / `Ok(false)` cleanly,
        // while valid Unicode-whitespace branch names and symlink `HEAD` work.
        let head_file = files_dir.path().join(".git/HEAD");
        std::fs::write(&head_file, b"ref: refs/heads/main\0evil\n").unwrap();
        assert_eq!(read_head_first_hop_ref(files_dir.path()).unwrap(), None);
        assert!(
            !is_git_head_unborn(files_dir.path()).unwrap(),
            "NUL-corrupted HEAD must be rejected by is_git_head_unborn even on modern Git"
        );
        std::fs::write(&head_file, b"ref: refs/heads/main\nextra\n").unwrap();
        assert_eq!(read_head_first_hop_ref(files_dir.path()).unwrap(), None);
        assert!(!is_git_head_unborn(files_dir.path()).unwrap());
        std::fs::write(&head_file, b"ref: refs/heads/main\n\n").unwrap();
        assert_eq!(read_head_first_hop_ref(files_dir.path()).unwrap(), None);
        assert!(!is_git_head_unborn(files_dir.path()).unwrap());
        std::fs::write(&head_file, b"ref: refs/heads/bad..name\n").unwrap();
        assert!(!is_git_head_unborn(files_dir.path()).unwrap());
        std::fs::write(&head_file, "ref: refs/heads/topic\u{00A0}\n".as_bytes()).unwrap();
        assert!(
            is_git_head_unborn(files_dir.path()).unwrap(),
            "valid unborn branch name ending in Unicode NBSP must not be corrupted by ASCII trimming"
        );
        // Existing ASCII `refs/heads/topic` must not mask an unborn `topic\u{00A0}`,
        // and a dangling `topic\u{00A0}` symref must be rejected even when `topic` does not exist.
        let ascii_topic_ref = files_dir.path().join(".git/refs/heads/topic");
        std::fs::write(&ascii_topic_ref, b"ref: refs/heads/other\n").unwrap();
        assert!(
            is_git_head_unborn(files_dir.path()).unwrap(),
            "existing ASCII `topic` ref must not hide an unborn `topic\\u{{00A0}}` branch"
        );
        std::fs::remove_file(&ascii_topic_ref).unwrap();
        let nbsp_dangling = std::process::Command::new("git")
            .args([
                "symbolic-ref",
                "refs/heads/topic\u{00A0}",
                "refs/heads/missing",
            ])
            .current_dir(files_dir.path())
            .output()
            .unwrap();
        assert!(nbsp_dangling.status.success());
        assert!(
            !is_git_head_unborn(files_dir.path()).unwrap(),
            "dangling symbolic branch ending in Unicode NBSP must not be treated as unborn"
        );
        // Trailing `\x0b` (VT) is not Git whitespace and must be rejected.
        std::fs::write(&head_file, b"ref: refs/heads/main\x0b\n").unwrap();
        assert_eq!(
            read_head_first_hop_ref(files_dir.path())
                .unwrap()
                .as_deref(),
            Some("refs/heads/main\x0b")
        );
        assert!(!is_git_head_unborn(files_dir.path()).unwrap());
        #[cfg(unix)]
        {
            std::fs::remove_file(&head_file).unwrap();
            std::os::unix::fs::symlink("refs/heads/main", &head_file).unwrap();
            assert_eq!(
                read_head_first_hop_ref(files_dir.path())
                    .unwrap()
                    .as_deref(),
                Some("refs/heads/main"),
                "symlink HEAD under core.preferSymlinkRefs must be read via read_link without recursing"
            );
        }

        // 2. Reftable backend (Git >= 2.45): accept genuinely absent branch and
        //    reject dangling or cyclic symbolic branches.
        let reftable_dir = tempfile::tempdir().unwrap();
        let rt_init = std::process::Command::new("git")
            .args(["init", "--ref-format=reftable", "-b", "main"])
            .current_dir(reftable_dir.path())
            .output()
            .unwrap();
        if rt_init.status.success() {
            assert!(
                is_git_head_unborn(reftable_dir.path()).unwrap(),
                "genuinely unborn reftable HEAD must be recognized as unborn"
            );
            let sym_dangling = std::process::Command::new("git")
                .args(["symbolic-ref", "refs/heads/main", "refs/heads/missing"])
                .current_dir(reftable_dir.path())
                .output()
                .unwrap();
            assert!(sym_dangling.status.success());
            assert!(
                !is_git_head_unborn(reftable_dir.path()).unwrap(),
                "dangling symbolic branch HEAD -> refs/heads/main -> refs/heads/missing on reftable must not be treated as unborn"
            );
            let sym_cycle = std::process::Command::new("git")
                .args(["symbolic-ref", "refs/heads/main", "refs/heads/main"])
                .current_dir(reftable_dir.path())
                .output()
                .unwrap();
            assert!(sym_cycle.status.success());
            assert!(
                !is_git_head_unborn(reftable_dir.path()).unwrap(),
                "cyclic symbolic branch on reftable must not be treated as unborn"
            );
        }
    }
}
