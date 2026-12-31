use crate::commands::audit::discovery::DiscoveryResult;
use crate::commands::audit::ignore::AuditIgnoreEvaluation;
use crate::commands::audit::osv::OsvVulnerability;
use crate::commands::audit::types::{AuditResult, summarize_findings};

/// Print JSON output for machine consumption.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands::audit) fn print_json_report(
    results: &[AuditResult],
    osv_vulns: &[OsvVulnerability],
    osv_degraded_reason: Option<&str>,
    discovery: &DiscoveryResult,
    checked_lpm: usize,
    behavioral: &super::super::behavior::BehavioralSummary,
    ignore_eval: &AuditIgnoreEvaluation,
    require_behavioral_coverage: bool,
    verdict: &super::super::AuditPolicyVerdict,
) -> Result<(), lpm_common::LpmError> {
    let (counts, _) = summarize_findings(results, osv_vulns);

    let mut json = serde_json::json!({
        "success": osv_degraded_reason.is_none()
            && (!require_behavioral_coverage || behavioral.coverage.complete),
        "behavioral_coverage": behavioral.coverage,
        "manager": discovery.manager.to_string(),
        "degraded": discovery.is_degraded,
        // `osv_degraded` is true when the OSV advisory database was
        // unreachable; `osv_vulnerabilities: 0` in that state is the
        // best LPM could say, NOT a confirmation that no CVEs exist.
        // CI gates that use this envelope must treat
        // `osv_degraded == true` as a fail-on-pipeline-issue, not a
        // clean scan.
        "osv_degraded": osv_degraded_reason.is_some(),
        "osv_degraded_reason": osv_degraded_reason,
        "scanned": discovery.packages.len(),
        "checked_lpm": checked_lpm,
        "packages_with_issues": results.iter().filter(|r| r.issues.iter().any(|i| !i.is_capability())).count(),
        "total_issues": results.iter().flat_map(|r| &r.issues).filter(|i| !i.is_capability()).count(),
        "total_capabilities": results.iter().flat_map(|r| &r.issues).filter(|i| i.is_capability()).count(),
        "osv_vulnerabilities": osv_vulns.len(),
        "ignored_osv_vulnerabilities": ignore_eval.ignored.len(),
        "counts": {
            "critical": counts.critical,
            "high": counts.high,
            "moderate": counts.moderate,
            "low": counts.low,
            "info": counts.info,
        },
        "packages": results.iter().map(|r| {
            serde_json::json!({
                "name": r.name,
                "version": r.version,
                "instance_id": r.instance_id.map(|instance_id| instance_id.to_string()),
                "path": r.path,
                "quality_score": r.quality_score,
                "capabilities": r.issues.iter().filter(|i| i.is_capability()).map(|i| {
                    let mut capability = serde_json::json!({
                        "rule_id": i.rule_id,
                        "name": i.message,
                        "policy_severity": i.severity,
                        "source": i.source,
                        "evidence": i.evidence,
                    });
                    if i.tests_only {
                        capability["tests_only"] = serde_json::json!(true);
                    }
                    capability
                }).collect::<Vec<_>>(),
                "issues": r.issues.iter().filter(|i| !i.is_capability()).map(|i| {
                    let mut issue = serde_json::json!({
                        "severity": i.severity,
                        "category": i.category,
                        "message": i.message,
                        "source": i.source,
                    });
                    if i.tests_only {
                        issue["tests_only"] = serde_json::json!(true);
                    }
                    if let Some(rule_id) = i.rule_id {
                        issue["rule_id"] = serde_json::json!(rule_id);
                        issue["evidence"] = serde_json::json!(i.evidence);
                    }
                    issue
                }).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
        "vulnerabilities": osv_vulns.iter().map(|v| {
            let mut entry = serde_json::json!({
                "package": v.package,
                "version": v.version,
                "id": v.id,
                "summary": v.summary,
                "severity": v.severity,
            });
            if !v.aliases.is_empty() {
                entry["aliases"] = serde_json::json!(v.aliases);
            }
            entry
        }).collect::<Vec<_>>(),
        "ignored_vulnerabilities": ignore_eval.ignored,
        "expired_ignores": ignore_eval.expired_ignores,
        "unused_ignores": ignore_eval.unused_ignores,
    });
    if ignore_eval.ignores_disabled {
        json["ignores_disabled"] = serde_json::json!(true);
    }
    if !ignore_eval.unused_ignores_checked && !ignore_eval.ignores_disabled {
        json["unused_ignores_checked"] = serde_json::json!(false);
    }
    if !ignore_eval.incomplete_ignores.is_empty() {
        json["incomplete_ignores"] = serde_json::json!(ignore_eval.incomplete_ignores);
    }
    if !ignore_eval.policy_failures.is_empty() {
        json["ignore_policy_failures"] = serde_json::json!(ignore_eval.policy_failures);
    }
    if !verdict.policy_failures.is_empty() {
        json["policy_failures"] = serde_json::json!(verdict.policy_failures);
    }
    let rendered = serde_json::to_string_pretty(&json).map_err(lpm_common::LpmError::Json)?;
    crate::output::write_stdout_line_ignoring_broken_pipe(&mut std::io::stdout().lock(), &rendered)
        .map_err(lpm_common::LpmError::Io)
}
