use std::collections::{HashMap, HashSet};

use lpm_common::color::Painted;

use crate::install_ui;

use super::format::{
    count_phrase, format_behavior_message, format_osv_severity, format_severity, info_tag_phrase,
    preview_package_names, preview_versioned_packages,
};
use crate::commands::audit::behavior::BehavioralSummary;
use crate::commands::audit::discovery::DiscoveryResult;
use crate::commands::audit::ignore::AuditIgnoreEvaluation;
use crate::commands::audit::osv::OsvVulnerability;
use crate::commands::audit::types::{AuditIssue, AuditResult};

pub(in crate::commands::audit) fn print_discovery_summary(discovery: &DiscoveryResult) {
    let total = discovery.packages.len();
    let mut message = format!("Analyzed {total} {}", install_ui::packages_word(total));
    if let Some(ref lockfile_path) = discovery.lockfile_path {
        if let Some(lockfile_name) = lockfile_path
            .file_name()
            .and_then(|f| f.to_str())
            .filter(|name| !name.is_empty())
        {
            message.push_str(" · ");
            message.push_str(&install_ui::dim(lockfile_name));
        }
    } else {
        message.push_str(" · ");
        message.push_str(&install_ui::dim("node_modules"));
    }

    install_ui::done_untrusted(&message);

    if discovery.lockfile_path.is_none() {
        install_ui::warn("No lockfile found; scanning node_modules directly");
    }
    if discovery.is_yarn_pnp {
        install_ui::warn("Yarn PnP detected; source scanning unavailable");
    }
}

pub(in crate::commands::audit) fn print_osv_status(osv_degraded_reason: Option<&str>) {
    if let Some(reason) = osv_degraded_reason {
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "{} database unavailable; vulnerability scan incomplete",
            install_ui::yellow("OSV")
        ));
        audit_eprintln!(
            "  {} {}",
            install_ui::dim("reason:"),
            lpm_common::sanitize_terminal_inline(reason)
        );
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Checked against {} database",
            install_ui::yellow("OSV")
        ));
    }
}

/// Print LPM package quality scores and all registry/local issues.
pub(in crate::commands::audit) fn print_lpm_results(
    results: &[AuditResult],
    lpm_packages: &[(String, String)],
) {
    if lpm_packages.is_empty() {
        return;
    }

    let lpm_names: HashSet<&str> = lpm_packages.iter().map(|(n, _)| n.as_str()).collect();

    for result in results {
        if !lpm_names.contains(result.name.as_str()) {
            continue;
        }

        let score_str = result
            .quality_score
            .map(|s| format!(" quality: {s}/100"))
            .unwrap_or_default();

        if result.issues.iter().all(|issue| issue.is_capability()) {
            let name = lpm_common::sanitize_terminal_inline(&result.name);
            let version = lpm_common::sanitize_terminal_inline(&result.version);
            audit_eprintln!(
                "  {} {}{}",
                "✓".green(),
                format!("{name}@{version}").dimmed(),
                score_str.dimmed(),
            );
            continue;
        }

        let name = lpm_common::sanitize_terminal_inline(&result.name);
        let version = lpm_common::sanitize_terminal_inline(&result.version);
        audit_eprintln!(
            "\n  {} {}",
            install_ui::yellow(&name),
            format!("({version}){score_str}").dimmed(),
        );

        for issue in &result.issues {
            if issue.is_capability() {
                continue;
            }
            let severity = issue.severity.to_ascii_lowercase();
            let icon = match severity.as_str() {
                "high" | "critical" => "✗".red().to_string(),
                "moderate" | "medium" => "!".yellow().to_string(),
                _ => "ℹ".blue().to_string(),
            };
            audit_eprintln!(
                "    {icon} {} {}{} {}",
                format_severity(&issue.severity),
                lpm_common::sanitize_terminal_inline(&issue.message),
                tests_only_suffix(issue),
                format!("[{}]", lpm_common::sanitize_terminal_inline(&issue.source)).dimmed()
            );
        }
    }
}

/// Marks an issue the registry found only in the package's test files.
fn tests_only_suffix(issue: &AuditIssue) -> &'static str {
    if issue.tests_only {
        " (tests only)"
    } else {
        ""
    }
}

/// Print OSV vulnerability results.
pub(in crate::commands::audit) fn print_osv_results(osv_vulns: &[OsvVulnerability]) {
    if osv_vulns.is_empty() {
        return;
    }

    audit_eprintln!();
    audit_eprintln!("  {}", install_ui::section("Vulnerabilities"));

    for vuln in osv_vulns {
        let package_safe = lpm_common::sanitize_for_terminal(&vuln.package);
        let version_safe = lpm_common::sanitize_for_terminal(&vuln.version);
        let id_safe = lpm_common::sanitize_for_terminal(&vuln.id);
        audit_eprintln!(
            "  {} {}@{}  {}  {}",
            "!".yellow(),
            package_safe,
            version_safe,
            install_ui::cyan(&id_safe),
            format_osv_severity(&vuln.severity),
        );
    }
}

/// Print ignored vulnerabilities, expired ignore rules, and unused ignore rules.
pub(in crate::commands::audit) fn print_ignore_results(ignore_eval: &AuditIgnoreEvaluation) {
    if !ignore_eval.ignored.is_empty() {
        audit_eprintln!();
        audit_eprintln!(
            "  {}",
            install_ui::section(&format!(
                "Ignored vulnerabilities ({})",
                ignore_eval.ignored.len()
            ))
        );
        for item in &ignore_eval.ignored {
            let package_safe = lpm_common::sanitize_for_terminal(&item.package);
            let version_safe = lpm_common::sanitize_for_terminal(&item.version);
            let id_safe = lpm_common::sanitize_for_terminal(&item.id);
            let mut details = Vec::new();
            if item.rule_id.as_ref() != item.id {
                details.push(format!(
                    "rule {}",
                    lpm_common::sanitize_terminal_inline(&item.rule_id)
                ));
            }
            if let Some(reason) = &item.reason {
                details.push(lpm_common::sanitize_terminal_inline(reason).into_owned());
            }
            if let Some(expires) = &item.expires {
                details.push(format!(
                    "expires {}",
                    lpm_common::sanitize_terminal_inline(expires)
                ));
            }
            let suffix = if details.is_empty() {
                String::new()
            } else {
                format!(
                    "  {}",
                    install_ui::dim(&format!("({})", details.join("; ")))
                )
            };
            audit_eprintln!(
                "  {} {}@{}  {}  {}{}",
                "·".dimmed(),
                package_safe,
                version_safe,
                install_ui::cyan(&id_safe),
                format_osv_severity(&item.severity),
                suffix,
            );
        }
    }

    if !ignore_eval.expired_ignores.is_empty() {
        audit_eprintln!();
        audit_eprintln!(
            "  {}",
            install_ui::section(&format!(
                "Expired audit ignores ({})",
                ignore_eval.expired_ignores.len()
            ))
        );
        for rule in &ignore_eval.expired_ignores {
            let id_safe = lpm_common::sanitize_terminal_inline(&rule.id);
            let exp_safe = rule
                .expires
                .as_deref()
                .map(lpm_common::sanitize_terminal_inline)
                .unwrap_or_default();
            audit_eprintln!(
                "  {} {}  {}",
                "!".yellow(),
                install_ui::yellow(&id_safe),
                install_ui::dim(&format!(
                    "expired {exp_safe} — no longer suppressing advisories"
                )),
            );
        }
    }

    if !ignore_eval.unused_ignores.is_empty() {
        audit_eprintln!();
        audit_eprintln!(
            "  {}",
            install_ui::section(&format!(
                "Unused audit ignores ({})",
                ignore_eval.unused_ignores.len()
            ))
        );
        for rule in &ignore_eval.unused_ignores {
            let id_safe = lpm_common::sanitize_terminal_inline(&rule.id);
            audit_eprintln!(
                "  {} {}  {}",
                "ℹ".blue(),
                install_ui::cyan(&id_safe),
                install_ui::dim("matched no installed vulnerabilities"),
            );
        }
    }

    if should_print_incomplete_ignores(ignore_eval) {
        audit_eprintln!();
        audit_eprintln!(
            "  {}",
            install_ui::section(&format!(
                "Incomplete audit ignores ({})",
                ignore_eval.incomplete_ignores.len()
            ))
        );
        for rule in &ignore_eval.incomplete_ignores {
            let id_safe = lpm_common::sanitize_terminal_inline(&rule.id);
            let missing = rule.missing.join(", ");
            audit_eprintln!(
                "  {} {}  {}",
                "!".yellow(),
                install_ui::cyan(&id_safe),
                install_ui::dim(&format!("missing {missing}")),
            );
        }
    }
}

fn should_print_incomplete_ignores(ignore_eval: &AuditIgnoreEvaluation) -> bool {
    ignore_eval.policy_failures.contains(&"incomplete_ignores")
        && !ignore_eval.incomplete_ignores.is_empty()
}

/// Print behavioral analysis findings grouped by severity tier.
///
/// Instead of listing every package individually (which can be thousands of lines),
/// groups findings by tag with counts and shows only a few example packages per tag.
pub(in crate::commands::audit) fn print_behavioral_results(
    results: &[AuditResult],
    lpm_packages: &[(String, String)],
) {
    let lpm_names: HashSet<&str> = lpm_packages.iter().map(|(n, _)| n.as_str()).collect();

    // Collect tag → packages mapping grouped by severity
    let mut critical_tags: HashMap<String, Vec<String>> = HashMap::new();
    let mut moderate_tags: HashMap<String, Vec<String>> = HashMap::new();
    let mut info_tags: HashMap<String, Vec<String>> = HashMap::new();
    let mut capabilities: HashMap<String, Vec<String>> = HashMap::new();

    for result in results {
        for issue in result.issues.iter().filter(|issue| issue.is_capability()) {
            capabilities
                .entry(issue.message.clone())
                .or_default()
                .push(format!(
                    "{}@{}{}",
                    result.name,
                    result.version,
                    tests_only_suffix(issue)
                ));
        }
        if lpm_names.contains(result.name.as_str()) {
            continue;
        }
        let pkg_id = format!("{}@{}", result.name, result.version);

        for issue in &result.issues {
            if issue.is_capability() {
                continue;
            }
            let sev = issue.severity.to_lowercase();
            let tags = match sev.as_str() {
                "critical" => &mut critical_tags,
                "high" | "moderate" => &mut moderate_tags,
                "info" => &mut info_tags,
                _ => &mut info_tags,
            };
            tags.entry(issue.message.clone())
                .or_default()
                .push(format!("{pkg_id}{}", tests_only_suffix(issue)));
        }
    }

    let has_critical = !critical_tags.is_empty();
    let has_moderate = !moderate_tags.is_empty();
    let has_info = !info_tags.is_empty();

    if !has_critical && !has_moderate && !has_info && capabilities.is_empty() {
        return;
    }

    audit_eprintln!();

    // Critical tier — show individual packages (these are truly suspicious)
    if has_critical {
        audit_eprintln!("  {}", install_ui::section("Suspicious packages"));
        let mut sorted: Vec<(&String, &Vec<String>)> = critical_tags.iter().collect();
        sorted.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
        for (message, packages) in sorted {
            audit_eprintln!(
                "  {} {}  {}",
                "✗".red(),
                "CRITICAL".red().bold(),
                lpm_common::sanitize_terminal_inline(message),
            );
            audit_eprintln!("              {}", preview_versioned_packages(packages, 4),);
        }
        audit_eprintln!();
    }

    // Moderate tier — show counts with a few examples
    if has_moderate {
        audit_eprintln!("  {}", install_ui::section("Behavioral flags"));
        // Sort by count descending
        let mut sorted: Vec<(&String, &Vec<String>)> = moderate_tags.iter().collect();
        sorted.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
        let mut table = install_ui::Table::new().align_right(1);
        for (message, packages) in sorted {
            table.row([
                install_ui::yellow("!"),
                install_ui::field(&packages.len().to_string()),
                format_behavior_message(message),
                preview_package_names(packages, 2),
            ]);
        }
        table.print_stderr();
        audit_eprintln!();
    }

    if !capabilities.is_empty() {
        audit_eprintln!("  {}", install_ui::section("Capabilities"));
        audit_eprintln!(
            "  {}",
            install_ui::dim(
                "API use detected in source; execution and malicious intent are not established."
            )
        );
        let mut sorted: Vec<_> = capabilities.iter().collect();
        sorted.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
        let mut table = install_ui::Table::new().align_right(1);
        for (name, packages) in sorted {
            table.row([
                install_ui::url("ℹ"),
                install_ui::field(&packages.len().to_string()),
                install_ui::field(name),
                preview_package_names(packages, 2),
            ]);
        }
        table.print_stderr();
        audit_eprintln!();
    }

    // Info tier — aggregate counts only, no package names
    if has_info {
        // Parse "flags: network, native bindings" → individual tags
        let mut tag_counts: HashMap<&str, usize> = HashMap::new();
        for (message, packages) in &info_tags {
            if let Some(flags) = message.strip_prefix("flags: ") {
                for flag in flags.split(", ") {
                    *tag_counts.entry(flag).or_default() += packages.len();
                }
            } else {
                // Non-flags info message (e.g., "high-entropy strings detected")
                tag_counts.insert(message.as_str(), packages.len());
            }
        }
        if !tag_counts.is_empty() {
            let mut sorted: Vec<(&&str, &usize)> = tag_counts.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let signal_count = tag_counts.values().sum();
            let summary_parts: Vec<String> = sorted
                .into_iter()
                .map(|(tag, count)| info_tag_phrase(tag, *count))
                .collect();
            let separator = format!(" {} ", install_ui::dim("·"));
            audit_eprintln!(
                "  {} · {}",
                install_ui::section("Behavioral metadata"),
                count_phrase(signal_count, "signal", "signals")
            );
            audit_eprintln!(
                "  {} {}",
                install_ui::dim("signals:"),
                summary_parts.join(&separator),
            );
        }
    }
}

/// Print final summary line.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands::audit) fn print_summary(
    results: &[AuditResult],
    osv_vulns: &[OsvVulnerability],
    behavioral: &BehavioralSummary,
    discovery: &DiscoveryResult,
    checked_lpm: usize,
    osv_degraded: bool,
    ignore_eval: &AuditIgnoreEvaluation,
    verdict: &crate::commands::audit::AuditPolicyVerdict,
) {
    audit_eprintln!();

    let total_scanned = discovery.packages.len();
    let vuln_count = osv_vulns.len();
    let lpm_actionable_issues: usize = results
        .iter()
        .filter(|r| r.name.starts_with("@lpm.dev/"))
        .flat_map(|result| &result.issues)
        .filter(|issue| !issue.is_capability() && issue.severity != "info")
        .count();
    let metadata_signals = results
        .iter()
        .flat_map(|result| &result.issues)
        .filter(|issue| !issue.is_capability() && issue.severity == "info")
        .count();
    let capability_signals = results
        .iter()
        .flat_map(|result| &result.issues)
        .filter(|issue| issue.is_capability())
        .count();

    let not_installed = match behavioral.coverage.not_installed_packages {
        0 => None,
        count => Some(format!("{count} not installed")),
    };

    let behavioral_incomplete = !behavioral.coverage.complete && !behavioral.coverage.skipped;
    if osv_degraded || behavioral_incomplete {
        let mut line = format!(
            "Audit incomplete · {total_scanned} {} scanned",
            install_ui::packages_word(total_scanned)
        );
        if let Some(not_installed) = &not_installed {
            line.push_str(" · ");
            line.push_str(not_installed);
        }
        install_ui::warn_untrusted(&line);
    } else if vuln_count == 0
        && lpm_actionable_issues == 0
        && behavioral.packages_with_actionable_findings == 0
    {
        let mut parts = vec![format!("{total_scanned} scanned")];
        if checked_lpm > 0 {
            parts.push(format!("{checked_lpm} LPM audited"));
        }
        if behavioral.coverage.skipped {
            parts.push("source scan skipped (--fail-on vuln)".to_string());
        } else if behavioral.packages_scanned > 0 {
            parts.push(format!("{} analyzed", behavioral.packages_scanned));
        }
        parts.extend(not_installed);
        if metadata_signals > 0 {
            parts.push(format!(
                "{metadata_signals} metadata signal{}",
                if metadata_signals == 1 { "" } else { "s" }
            ));
        }
        if capability_signals > 0 {
            parts.push(count_phrase(
                capability_signals,
                "capability",
                "capabilities",
            ));
        }
        if !ignore_eval.ignored.is_empty() {
            parts.push(format!("{} ignored", ignore_eval.ignored.len()));
        }
        if verdict.behavior_failed {
            let policy_label = verdict.fail_on_flag.unwrap_or("--fail-on behavior");
            let mut failure_parts = Vec::new();
            if verdict.high_capability_packages > 0 {
                failure_parts.push(format!(
                    "{} {} with high-severity capabilities",
                    verdict.high_capability_packages,
                    install_ui::packages_word(verdict.high_capability_packages),
                ));
            } else {
                failure_parts.push("behavioral findings exceeded threshold".to_string());
            }
            if !ignore_eval.policy_failures.is_empty() {
                failure_parts.push(ignore_eval.format_policy_failures());
            }
            install_ui::warn_untrusted(&format!(
                "Audit policy failed ({policy_label}) · {} · {}",
                failure_parts.join(" · "),
                parts.join(" · ")
            ));
        } else if !ignore_eval.policy_failures.is_empty() {
            install_ui::warn_untrusted(&format!(
                "Audit ignore policy failed · {} · {}",
                ignore_eval.format_policy_failures(),
                parts.join(" · ")
            ));
        } else if behavioral.coverage.skipped {
            install_ui::done_untrusted(&format!(
                "No vulnerabilities found · {}",
                parts.join(" · ")
            ));
        } else {
            install_ui::done_untrusted(&format!(
                "No security issues found · {}",
                parts.join(" · ")
            ));
        }
    } else {
        let line = format_actionable_summary_line(
            vuln_count,
            lpm_actionable_issues,
            behavioral.packages_with_actionable_findings,
            total_scanned,
            not_installed.as_deref(),
            ignore_eval,
            verdict,
        );
        install_ui::warn_untrusted(&line);
    }
}

fn format_actionable_summary_line(
    vuln_count: usize,
    lpm_actionable_issues: usize,
    suspicious_packages: usize,
    total_scanned: usize,
    not_installed: Option<&str>,
    ignore_eval: &AuditIgnoreEvaluation,
    verdict: &crate::commands::audit::AuditPolicyVerdict,
) -> String {
    let mut parts = Vec::new();
    if verdict.behavior_failed {
        let policy_label = verdict.fail_on_flag.unwrap_or("--fail-on behavior");
        parts.push(format!("Audit policy failed ({policy_label})"));
    }
    if vuln_count > 0 {
        parts.push(count_phrase(vuln_count, "vulnerability", "vulnerabilities"));
    }
    if !ignore_eval.ignored.is_empty() {
        parts.push(format!("{} ignored", ignore_eval.ignored.len()));
    }
    if suspicious_packages > 0 {
        parts.push(count_phrase(
            suspicious_packages,
            "suspicious",
            "suspicious",
        ));
    }
    if lpm_actionable_issues > 0 {
        parts.push(count_phrase(
            lpm_actionable_issues,
            "LPM issue",
            "LPM issues",
        ));
    }
    if !ignore_eval.policy_failures.is_empty() {
        parts.push(format!(
            "ignore policy failed ({})",
            ignore_eval.format_policy_failures()
        ));
    }
    parts.push(format!("{total_scanned} scanned"));
    if let Some(not_installed) = not_installed {
        parts.push(not_installed.to_string());
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::audit::AuditPolicyVerdict;
    use crate::commands::audit::ignore::IncompleteAuditIgnoreRuleView;

    #[test]
    fn actionable_summary_names_failed_behavior_policy_alongside_vulns() {
        let ignore_eval = AuditIgnoreEvaluation::default();
        let verdict = AuditPolicyVerdict {
            should_fail: true,
            behavior_failed: true,
            high_capability_packages: 1,
            fail_on_flag: Some("--fail-on behavior"),
            policy_failures: vec!["behavior"],
        };
        let line = format_actionable_summary_line(2, 0, 0, 10, None, &ignore_eval, &verdict);
        assert!(
            line.contains("Audit policy failed (--fail-on behavior)"),
            "human summary must name failed behavior policy even when vulns exist: {line}"
        );
        assert!(line.contains("vulnerabilities"), "{line}");
    }

    #[test]
    fn incomplete_ignores_human_section_only_prints_when_strict_ignores_is_active() {
        let mut ignore_eval = AuditIgnoreEvaluation::default();
        ignore_eval
            .incomplete_ignores
            .push(IncompleteAuditIgnoreRuleView {
                id: "GHSA-test-1234".into(),
                packages: vec![],
                reason: None,
                expires: None,
                missing: vec!["reason", "expires"],
            });
        assert!(
            !should_print_incomplete_ignores(&ignore_eval),
            "plain audit without --strict-ignores must not emit incomplete ignores noise"
        );

        ignore_eval.policy_failures.push("incomplete_ignores");
        assert!(
            should_print_incomplete_ignores(&ignore_eval),
            "--strict-ignores must emit the incomplete ignores section"
        );
    }
}
