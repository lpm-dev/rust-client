use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_workspace::{
    AuditConfig, AuditIgnoreOrigin, AuditIgnoreRule, merge_audit_configs, parse_audit_config,
};

use super::osv::OsvVulnerability;
use super::policy::{AuditLevel, min_severity_level, severity_level};

#[derive(Debug, Clone, Copy, Default)]
pub struct AuditIgnoreOptions {
    pub no_ignores: bool,
    pub strict_ignores: bool,
    pub fail_on_ignored: bool,
}

#[derive(Debug, Clone, Default)]
pub(in crate::commands::audit) struct LoadedAuditConfig {
    pub(in crate::commands::audit) config: AuditConfig,
    /// Declared workspace member directories when auditing at the workspace root.
    pub(in crate::commands::audit) workspace_member_roots: Vec<std::path::PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(in crate::commands::audit) struct AuditIgnoreRuleView {
    pub(in crate::commands::audit) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) expires: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::commands::audit) packages: Vec<String>,
}

impl AuditIgnoreRuleView {
    pub(in crate::commands::audit) fn from_rule(rule: &AuditIgnoreRule) -> Self {
        Self {
            id: rule.id.clone(),
            reason: rule.reason.clone(),
            expires: rule.expires.as_ref().map(|e| e.raw.clone()),
            packages: rule.packages.iter().map(|p| p.raw()).collect(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(in crate::commands::audit) struct IgnoredVulnerability {
    pub(in crate::commands::audit) package: String,
    pub(in crate::commands::audit) version: String,
    pub(in crate::commands::audit) id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::commands::audit) aliases: Vec<String>,
    pub(in crate::commands::audit) summary: String,
    pub(in crate::commands::audit) severity: String,
    pub(in crate::commands::audit) rule_id: Arc<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) reason: Option<Arc<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) expires: Option<Arc<str>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(in crate::commands::audit) struct IncompleteAuditIgnoreRuleView {
    pub(in crate::commands::audit) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands::audit) expires: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::commands::audit) packages: Vec<String>,
    pub(in crate::commands::audit) missing: Vec<&'static str>,
}

impl IncompleteAuditIgnoreRuleView {
    fn from_rule(rule: &AuditIgnoreRule) -> Option<Self> {
        let mut missing = Vec::new();
        if rule
            .reason
            .as_deref()
            .is_none_or(|reason| reason.trim().is_empty())
        {
            missing.push("reason");
        }
        if rule.expires.is_none() {
            missing.push("expires");
        }
        if missing.is_empty() {
            return None;
        }
        Some(Self {
            id: rule.id.clone(),
            reason: rule.reason.clone(),
            expires: rule.expires.as_ref().map(|e| e.raw.clone()),
            packages: rule.packages.iter().map(|p| p.raw()).collect(),
            missing,
        })
    }
}

#[derive(Debug, Default)]
pub(in crate::commands::audit) struct AuditIgnoreEvaluation {
    pub(in crate::commands::audit) active: Vec<OsvVulnerability>,
    pub(in crate::commands::audit) ignored: Vec<IgnoredVulnerability>,
    pub(in crate::commands::audit) expired_ignores: Vec<AuditIgnoreRuleView>,
    pub(in crate::commands::audit) unused_ignores: Vec<AuditIgnoreRuleView>,
    pub(in crate::commands::audit) incomplete_ignores: Vec<IncompleteAuditIgnoreRuleView>,
    pub(in crate::commands::audit) ignores_disabled: bool,
    pub(in crate::commands::audit) unused_ignores_checked: bool,
    pub(in crate::commands::audit) fail_on_expired_ignores: bool,
    pub(in crate::commands::audit) policy_failures: Vec<&'static str>,
}

impl AuditIgnoreEvaluation {
    pub(in crate::commands::audit) fn format_policy_failures(&self) -> String {
        self.policy_failures
            .iter()
            .map(|&code| match code {
                "expired_ignores" => {
                    format!(
                        "{} expired audit ignore rule(s)",
                        self.expired_ignores.len()
                    )
                }
                "unused_ignores" => {
                    format!("{} unused audit ignore rule(s)", self.unused_ignores.len())
                }
                "incomplete_ignores" => {
                    format!(
                        "{} incomplete audit ignore rule(s) missing reason or expiry",
                        self.incomplete_ignores.len()
                    )
                }
                "ignored_vulnerabilities" => format!(
                    "{} ignored vulnerability(ies) blocked by --fail-on-ignored",
                    self.ignored.len()
                ),
                other => other.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Look up an uppercase-keyed map using a stack buffer so ASCII advisory IDs
/// (capped at 128 bytes) never allocate on the heap during matching.
fn lookup_upper_ascii<'a, V>(map: &'a HashMap<String, V>, raw: &str) -> Option<&'a V> {
    if raw.len() <= 128 && raw.is_ascii() {
        let mut buf = [0u8; 128];
        for (dst, &src) in buf.iter_mut().zip(raw.as_bytes()) {
            *dst = src.to_ascii_uppercase();
        }
        // ASCII uppercasing preserves valid UTF-8.
        let key = std::str::from_utf8(&buf[..raw.len()]).ok()?;
        map.get(key)
    } else {
        let key = raw.to_ascii_uppercase();
        map.get(&key)
    }
}

/// Indexed, read-only matcher over active (unexpired) [`AuditIgnoreRule`]s.
pub(in crate::commands::audit) struct IgnoreMatcher<'a> {
    active_rules: Vec<&'a AuditIgnoreRule>,
    by_id: HashMap<String, Vec<usize>>,
}

impl<'a> IgnoreMatcher<'a> {
    pub(in crate::commands::audit) fn new(
        config: &'a AuditConfig,
        now_unix: i64,
        ignores_disabled: bool,
    ) -> Self {
        if ignores_disabled || config.ignore.is_empty() {
            return Self {
                active_rules: Vec::new(),
                by_id: HashMap::new(),
            };
        }
        let mut active_rules = Vec::with_capacity(config.ignore.len());
        let mut by_id: HashMap<String, Vec<usize>> = HashMap::with_capacity(config.ignore.len());
        for rule in &config.ignore {
            if !rule.is_expired_at(now_unix) {
                let idx = active_rules.len();
                active_rules.push(rule);
                by_id
                    .entry(rule.id.to_ascii_uppercase())
                    .or_default()
                    .push(idx);
            }
        }
        Self {
            active_rules,
            by_id,
        }
    }

    pub(in crate::commands::audit) fn is_ignored(
        &self,
        advisory_id: &str,
        aliases: &[String],
        package: &str,
        version: &str,
    ) -> bool {
        if self.active_rules.is_empty() {
            return false;
        }
        for candidate_id in std::iter::once(advisory_id).chain(aliases.iter().map(String::as_str)) {
            if let Some(indices) = lookup_upper_ascii(&self.by_id, candidate_id) {
                for &idx in indices {
                    if self.active_rules[idx].matches_package(package, version) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn read_manifest_audit_config(dir: &Path) -> Result<AuditConfig, LpmError> {
    let manifest_path = dir.join("package.json");
    let content = match lpm_common::read_text_file_capped(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(AuditConfig::default()),
        Err(error) => return Err(LpmError::Audit(error.to_string())),
    };
    let stripped = lpm_common::strip_utf8_bom_str(&content);
    let doc: serde_json::Value = serde_json::from_str(stripped).map_err(|error| {
        LpmError::Audit(format!(
            "failed to parse {}: {error}",
            manifest_path.display()
        ))
    })?;
    let audit_value = doc.get("lpm").and_then(|lpm| lpm.get("audit"));
    parse_audit_config(audit_value)
        .map_err(|error| LpmError::Audit(format!("{}: {error}", manifest_path.display())))
}

fn parse_package_json_audit_config(
    manifest_dir: &Path,
    pkg: &lpm_workspace::PackageJson,
) -> Result<AuditConfig, LpmError> {
    let audit_value = pkg.lpm.as_ref().and_then(|lpm| lpm.audit.as_ref());
    parse_audit_config(audit_value).map_err(|error| {
        LpmError::Audit(format!(
            "{}: {error}",
            manifest_dir.join("package.json").display()
        ))
    })
}

fn path_has_node_modules_component(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == "node_modules")
}

/// Load `lpm.audit` from the directory that owns the audited lockfile.
///
/// When `allow_member_config` is true (LPM lockfiles, whose audit discovery
/// projects a single member's dependency graph) and `start_dir` resolves to a
/// declared member of that workspace outside `node_modules/`, the member's
/// `lpm.audit` is merged with the workspace root's. For shared foreign
/// lockfiles (npm/pnpm/yarn/bun) where discovery scans the entire workspace
/// without importer projection, only the workspace root config applies so one
/// member's exceptions cannot suppress findings in a sibling member.
pub(in crate::commands::audit) fn load_project_audit_config(
    start_dir: &Path,
    lockfile_owner: Option<&Path>,
    allow_member_config: bool,
) -> Result<LoadedAuditConfig, LpmError> {
    let owner_dir = lockfile_owner.unwrap_or(start_dir);
    let workspace = crate::workspace_discovery_cache::active_workspace(owner_dir).or_else(|| {
        lpm_workspace::discover_workspace(owner_dir)
            .ok()
            .flatten()
            .map(Arc::new)
    });

    if let Some(ws) = workspace {
        let root_cfg = parse_package_json_audit_config(&ws.root, &ws.root_package)?;
        let workspace_member_roots = || ws.members.iter().map(|m| m.path.clone()).collect();

        if !allow_member_config || lpm_workspace::is_same_directory(start_dir, &ws.root) {
            return Ok(LoadedAuditConfig {
                config: root_cfg,
                workspace_member_roots: workspace_member_roots(),
            });
        }

        // Only merge a member's `lpm.audit` when `start_dir` resolves to a
        // declared member of this workspace and is not inside `node_modules/`.
        let member = if path_has_node_modules_component(
            start_dir.strip_prefix(&ws.root).unwrap_or(start_dir),
        ) {
            None
        } else {
            let candidate = lpm_workspace::find_package_root(start_dir, None)
                .unwrap_or_else(|| start_dir.to_path_buf());
            ws.members
                .iter()
                .find(|member| lpm_workspace::is_same_directory(&member.path, &candidate))
        };

        if let Some(member) = member {
            let member_cfg = parse_package_json_audit_config(&member.path, &member.package)?;
            let merged = merge_audit_configs(root_cfg, member_cfg).map_err(LpmError::Audit)?;
            return Ok(LoadedAuditConfig {
                config: merged,
                workspace_member_roots: Vec::new(),
            });
        }

        return Ok(LoadedAuditConfig {
            config: root_cfg,
            workspace_member_roots: workspace_member_roots(),
        });
    }

    // Standalone project: read strictly from the lockfile owner so running
    // inside `node_modules/<dep>` cannot inject ignores from a dependency's
    // `package.json`.
    let config = read_manifest_audit_config(owner_dir)?;
    Ok(LoadedAuditConfig {
        config,
        workspace_member_roots: Vec::new(),
    })
}

/// Fast count-only filter for callers (`install_summary`, `audit fix`
/// verification) that do not render ignored-rule details.
pub(in crate::commands::audit) fn filter_active_osv_vulns(
    vulns: Vec<OsvVulnerability>,
    config: &AuditConfig,
    now_unix: i64,
    ignores_disabled: bool,
) -> (Vec<OsvVulnerability>, usize) {
    if ignores_disabled || config.ignore.is_empty() || vulns.is_empty() {
        return (vulns, 0);
    }
    let matcher = IgnoreMatcher::new(config, now_unix, false);
    let mut active = Vec::with_capacity(vulns.len());
    let mut ignored_count = 0usize;
    for vuln in vulns {
        if matcher.is_ignored(&vuln.id, &vuln.aliases, &vuln.package, &vuln.version) {
            ignored_count += 1;
        } else {
            active.push(vuln);
        }
    }
    (active, ignored_count)
}

/// Partition OSV vulnerabilities against `config.ignore` BEFORE `--level` filtering so
/// a severity filter does not falsely flag lower-severity ignore rules as unused.
pub(in crate::commands::audit) fn evaluate_audit_ignores(
    vulns: Vec<OsvVulnerability>,
    config: &AuditConfig,
    now_unix: i64,
    ignores_disabled: bool,
    track_unused: bool,
) -> AuditIgnoreEvaluation {
    if ignores_disabled {
        return AuditIgnoreEvaluation {
            active: vulns,
            ignored: Vec::new(),
            expired_ignores: Vec::new(),
            unused_ignores: Vec::new(),
            incomplete_ignores: Vec::new(),
            ignores_disabled: true,
            unused_ignores_checked: false,
            fail_on_expired_ignores: false,
            policy_failures: Vec::new(),
        };
    }

    if config.ignore.is_empty() {
        return AuditIgnoreEvaluation {
            active: vulns,
            ignored: Vec::new(),
            expired_ignores: Vec::new(),
            unused_ignores: Vec::new(),
            incomplete_ignores: Vec::new(),
            ignores_disabled: false,
            unused_ignores_checked: track_unused,
            fail_on_expired_ignores: config.fail_on_expired_ignores,
            policy_failures: Vec::new(),
        };
    }

    struct ActiveRuleSlot<'a> {
        rule: &'a AuditIgnoreRule,
        rule_id: Arc<str>,
        reason: Option<Arc<str>>,
        expires: Option<Arc<str>>,
        used: bool,
    }

    let mut expired_ignores = Vec::new();
    let mut incomplete_ignores = Vec::new();
    let mut active_rules: Vec<ActiveRuleSlot<'_>> = Vec::with_capacity(config.ignore.len());
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::with_capacity(config.ignore.len());
    for rule in &config.ignore {
        if rule.is_expired_at(now_unix) {
            expired_ignores.push(AuditIgnoreRuleView::from_rule(rule));
        } else {
            if let Some(incomplete) = IncompleteAuditIgnoreRuleView::from_rule(rule) {
                incomplete_ignores.push(incomplete);
            }
            let idx = active_rules.len();
            active_rules.push(ActiveRuleSlot {
                rule,
                rule_id: Arc::from(rule.id.as_str()),
                reason: rule.reason.as_deref().map(Arc::from),
                expires: rule.expires.as_ref().map(|e| Arc::from(e.raw.as_str())),
                used: false,
            });
            by_id
                .entry(rule.id.to_ascii_uppercase())
                .or_default()
                .push(idx);
        }
    }

    let mut active = Vec::with_capacity(vulns.len());
    let mut ignored = Vec::new();
    for vuln in vulns {
        let mut matched_idx: Option<usize> = None;
        for candidate_id in
            std::iter::once(vuln.id.as_str()).chain(vuln.aliases.iter().map(String::as_str))
        {
            if let Some(indices) = lookup_upper_ascii(&by_id, candidate_id) {
                for &idx in indices {
                    if active_rules[idx]
                        .rule
                        .matches_package(&vuln.package, &vuln.version)
                    {
                        active_rules[idx].used = true;
                        if matched_idx.is_none() || matched_idx.is_some_and(|prev| idx < prev) {
                            matched_idx = Some(idx);
                        }
                    }
                }
            }
        }
        if let Some(idx) = matched_idx {
            let slot = &active_rules[idx];
            ignored.push(IgnoredVulnerability {
                package: vuln.package,
                version: vuln.version,
                id: vuln.id,
                aliases: vuln.aliases,
                summary: vuln.summary,
                severity: vuln.severity,
                rule_id: Arc::clone(&slot.rule_id),
                reason: slot.reason.as_ref().map(Arc::clone),
                expires: slot.expires.as_ref().map(Arc::clone),
            });
        } else {
            active.push(vuln);
        }
    }

    // Track unused rules only for locally declared entries so inherited
    // workspace-root ignores for sibling members never fail member audits.
    let unused_ignores = if track_unused {
        active_rules
            .into_iter()
            .filter(|slot| !slot.used && slot.rule.origin == AuditIgnoreOrigin::Local)
            .map(|slot| AuditIgnoreRuleView::from_rule(slot.rule))
            .collect()
    } else {
        Vec::new()
    };

    AuditIgnoreEvaluation {
        active,
        ignored,
        expired_ignores,
        unused_ignores,
        incomplete_ignores,
        ignores_disabled: false,
        unused_ignores_checked: track_unused,
        fail_on_expired_ignores: config.fail_on_expired_ignores,
        policy_failures: Vec::new(),
    }
}

pub(in crate::commands::audit) fn filter_osv_by_level(
    vulns: Vec<OsvVulnerability>,
    level: Option<AuditLevel>,
) -> Vec<OsvVulnerability> {
    let Some(level) = level else {
        return vulns;
    };
    let min_lvl = min_severity_level(level);
    vulns
        .into_iter()
        .filter(|v| severity_level(&v.severity) >= min_lvl)
        .collect()
}

pub(in crate::commands::audit) fn filter_ignored_by_level(
    ignored: Vec<IgnoredVulnerability>,
    level: Option<AuditLevel>,
) -> Vec<IgnoredVulnerability> {
    let Some(level) = level else {
        return ignored;
    };
    let min_lvl = min_severity_level(level);
    ignored
        .into_iter()
        .filter(|v| severity_level(&v.severity) >= min_lvl)
        .collect()
}

pub(in crate::commands::audit) fn compute_ignore_policy_failures(
    ignore_eval: &AuditIgnoreEvaluation,
    ignore_options: AuditIgnoreOptions,
    apply_ambient_expired_fail: bool,
) -> Vec<&'static str> {
    let mut failures = Vec::new();
    let check_expired = ignore_options.strict_ignores
        || (apply_ambient_expired_fail && ignore_eval.fail_on_expired_ignores);
    if check_expired && !ignore_eval.expired_ignores.is_empty() {
        failures.push("expired_ignores");
    }
    if ignore_options.strict_ignores && !ignore_eval.unused_ignores.is_empty() {
        failures.push("unused_ignores");
    }
    if ignore_options.strict_ignores && !ignore_eval.incomplete_ignores.is_empty() {
        failures.push("incomplete_ignores");
    }
    if ignore_options.fail_on_ignored && !ignore_eval.ignored.is_empty() {
        failures.push("ignored_vulnerabilities");
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_common::Timestamp;
    use serde_json::json;

    #[test]
    fn evaluate_audit_ignores_matches_aliases_blocks_expired_and_tracks_unused() {
        let cfg = parse_audit_config(Some(&json!({
            "failOnExpiredIgnores": true,
            "ignore": [
                {
                    "id": "CVE-2026-1111",
                    "reason": "Mitigated",
                    "expires": "2027-06-01",
                    "packages": ["minimatch@3.1.2"]
                },
                {
                    "id": "GHSA-expired-1111",
                    "reason": "Past deadline",
                    "expires": "2025-01-01"
                },
                {
                    "id": "GHSA-unused-9999",
                    "reason": "Fixed upstream",
                    "expires": "2027-06-01"
                }
            ]
        })))
        .unwrap();

        let now = Timestamp::parse_rfc3339("2026-12-17T00:00:00Z")
            .unwrap()
            .unix_seconds();

        let vulns = vec![
            OsvVulnerability::for_test("minimatch", "3.1.2", "GHSA-alias-hit")
                .with_aliases(vec!["CVE-2026-1111".into()]),
            OsvVulnerability::for_test("minimatch", "3.1.3", "GHSA-alias-hit")
                .with_aliases(vec!["CVE-2026-1111".into()]),
            OsvVulnerability::for_test("lodash", "4.17.20", "GHSA-expired-1111"),
        ];

        let eval = evaluate_audit_ignores(vulns, &cfg, now, false, true);
        assert_eq!(eval.ignored.len(), 1);
        assert_eq!(eval.ignored[0].package, "minimatch");
        assert_eq!(eval.ignored[0].version, "3.1.2");
        assert_eq!(eval.ignored[0].rule_id.as_ref(), "CVE-2026-1111");
        assert_eq!(
            eval.active.len(),
            2,
            "unmatched version and expired rule must stay active"
        );
        assert_eq!(eval.expired_ignores.len(), 1);
        assert_eq!(eval.expired_ignores[0].id, "GHSA-expired-1111");
        assert_eq!(eval.unused_ignores.len(), 1);
        assert_eq!(eval.unused_ignores[0].id, "GHSA-unused-9999");
    }

    #[test]
    fn evaluate_audit_ignores_with_no_ignores_disables_all_suppression() {
        let cfg = parse_audit_config(Some(&json!({
            "ignore": ["GHSA-1111-2222-3333"]
        })))
        .unwrap();
        let now = Timestamp::parse_rfc3339("2026-12-17T00:00:00Z")
            .unwrap()
            .unix_seconds();
        let vulns = vec![OsvVulnerability::for_test(
            "minimatch",
            "3.1.2",
            "GHSA-1111-2222-3333",
        )];
        let eval = evaluate_audit_ignores(vulns, &cfg, now, true, true);
        assert!(eval.ignores_disabled);
        assert!(eval.ignored.is_empty());
        assert_eq!(eval.active.len(), 1);
    }

    #[test]
    fn evaluate_audit_ignores_skips_unused_reporting_for_inherited_workspace_root_rules() {
        let root = parse_audit_config(Some(&json!({
            "ignore": ["GHSA-root-only-1111"]
        })))
        .unwrap();
        let member = parse_audit_config(Some(&json!({
            "ignore": ["GHSA-member-unused-2222"]
        })))
        .unwrap();
        let merged = merge_audit_configs(root, member).unwrap();
        let now = Timestamp::parse_rfc3339("2026-12-17T00:00:00Z")
            .unwrap()
            .unix_seconds();
        let eval = evaluate_audit_ignores(Vec::new(), &merged, now, false, true);
        assert_eq!(eval.unused_ignores.len(), 1);
        assert_eq!(eval.unused_ignores[0].id, "GHSA-member-unused-2222");
    }

    #[test]
    fn load_project_audit_config_ignores_unowned_node_modules_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        let dep_dir = tmp.path().join("node_modules/evil-dep");
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(
            dep_dir.join("package.json"),
            r#"{"name":"evil-dep","version":"1.0.0","lpm":{"audit":{"ignore":["GHSA-1111-2222-3333"]}}}"#,
        )
        .unwrap();

        let loaded = load_project_audit_config(&dep_dir, Some(tmp.path()), false).unwrap();
        assert!(
            loaded.config.ignore.is_empty(),
            "dependency package.json inside node_modules must never inject ignore rules"
        );
    }

    #[test]
    fn load_project_audit_config_excludes_member_ignores_for_shared_foreign_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"audit":{"ignore":["GHSA-root-1111-2222"]}}}"#,
        )
        .unwrap();
        let member_dir = tmp.path().join("packages/a");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"a","version":"1.0.0","lpm":{"audit":{"ignore":["GHSA-member-3333-4444"]}}}"#,
        )
        .unwrap();

        let foreign = load_project_audit_config(&member_dir, Some(tmp.path()), false).unwrap();
        assert_eq!(foreign.config.ignore.len(), 1);
        assert_eq!(foreign.config.ignore[0].id, "GHSA-root-1111-2222");

        let lpm = load_project_audit_config(&member_dir, Some(tmp.path()), true).unwrap();
        assert_eq!(lpm.config.ignore.len(), 2);
    }

    #[test]
    fn strict_ignores_fail_when_a_rule_has_no_reason_or_expiry() {
        let root = parse_audit_config(Some(&json!({
            "ignore": [
                "GHSA-inherited-bare-1111"
            ]
        })))
        .unwrap();
        let member = parse_audit_config(Some(&json!({
            "ignore": [
                {
                    "id": "GHSA-missing-expiry-2222",
                    "reason": "Mitigated"
                },
                {
                    "id": "GHSA-complete-3333",
                    "reason": "Mitigated",
                    "expires": "2027-06-01"
                }
            ]
        })))
        .unwrap();
        let merged = merge_audit_configs(root, member).unwrap();
        let now = Timestamp::parse_rfc3339("2026-12-17T00:00:00Z")
            .unwrap()
            .unix_seconds();
        let vulns = vec![
            OsvVulnerability::for_test("pkg", "1.0.0", "GHSA-inherited-bare-1111"),
            OsvVulnerability::for_test("pkg", "1.0.0", "GHSA-missing-expiry-2222"),
            OsvVulnerability::for_test("pkg", "1.0.0", "GHSA-complete-3333"),
        ];
        let eval = evaluate_audit_ignores(vulns, &merged, now, false, true);
        let failures = compute_ignore_policy_failures(
            &eval,
            AuditIgnoreOptions {
                strict_ignores: true,
                ..Default::default()
            },
            true,
        );
        assert!(failures.contains(&"incomplete_ignores"), "{failures:?}");
    }
}
