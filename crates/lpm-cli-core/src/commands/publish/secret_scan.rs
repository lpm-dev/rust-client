use std::collections::HashSet;

use crate::install_ui;
use lpm_common::LpmError;
use lpm_security::behavioral::roles::is_test_path;
use lpm_security::behavioral::secrets::{
    SecretMatch, SecretScanResult, is_documentation_path, is_known_secret_pattern,
};

#[derive(Debug, Eq, PartialEq)]
pub(super) enum SecretScanLine {
    Warn(install_ui::TerminalLine),
    Failed(install_ui::TerminalLine),
    Detail(install_ui::TerminalLine),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct SecretScanAllowRule {
    pub(super) path: String,
    pub(super) pattern: String,
}

fn normalize_package_relative_path(raw: &str) -> &str {
    raw.trim().trim_start_matches("./")
}

pub(super) fn parse_secret_scan_allowlist(
    pkg_json: &serde_json::Value,
) -> Result<Vec<SecretScanAllowRule>, LpmError> {
    let Some(lpm_section) = pkg_json.get("lpm") else {
        return Ok(Vec::new());
    };
    let Some(allow_value) = lpm_section.get("secretScanAllow") else {
        return Ok(Vec::new());
    };
    let items = allow_value.as_array().ok_or_else(|| {
        LpmError::ProjectFile(
            "`lpm.secretScanAllow` in package.json must be an array of { \"path\", \"pattern\" } objects"
                .into(),
        )
    })?;

    let mut rules = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}]` must be an object with `path` and `pattern` fields"
            ))
        })?;
        let raw_path = obj
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                LpmError::ProjectFile(format!(
                    "`lpm.secretScanAllow[{idx}].path` must be a non-empty relative file path"
                ))
            })?;
        let raw_pattern = obj
            .get("pattern")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                LpmError::ProjectFile(format!(
                    "`lpm.secretScanAllow[{idx}].pattern` must be an exact secret pattern name"
                ))
            })?;
        if let Some(reason) = obj.get("reason")
            && !reason.is_string()
        {
            return Err(LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}].reason` must be a string"
            )));
        }

        let path = normalize_package_relative_path(raw_path);
        if path.is_empty()
            || path.starts_with('/')
            || path.contains('\\')
            || path.contains(':')
            || path.contains('*')
            || path.contains('?')
            || path.contains('[')
            || path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}].path` must be an exact package-relative path without wildcards or traversal"
            )));
        }

        let pattern = raw_pattern.trim();
        if pattern.is_empty()
            || pattern.contains('*')
            || pattern.contains('?')
            || !pattern
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}].pattern` must be an exact pattern name without wildcards"
            )));
        }
        if pattern == "blocked_file" {
            return Err(LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}].pattern` cannot allowlist `blocked_file`; remove sensitive credential files from the package instead"
            )));
        }
        if !is_known_secret_pattern(pattern) {
            return Err(LpmError::ProjectFile(format!(
                "`lpm.secretScanAllow[{idx}].pattern` is not a recognized secret pattern: `{pattern}`"
            )));
        }

        rules.push(SecretScanAllowRule {
            path: path.to_string(),
            pattern: pattern.to_string(),
        });
    }
    Ok(rules)
}

fn is_downgraded_doc_or_test_match(secret_match: &SecretMatch) -> bool {
    let Some(path) = secret_match
        .file_path
        .as_deref()
        .map(normalize_package_relative_path)
    else {
        return false;
    };
    match secret_match.pattern_name.as_str() {
        "generic_password" => is_documentation_path(path) || is_test_path(path),
        "google_api_key" | "database_url_credentials" => is_documentation_path(path),
        _ => false,
    }
}

fn is_allowlisted_match(secret_match: &SecretMatch, allowlist: &[SecretScanAllowRule]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let Some(path) = secret_match
        .file_path
        .as_deref()
        .map(normalize_package_relative_path)
    else {
        return false;
    };
    allowlist
        .iter()
        .any(|rule| rule.path == path && rule.pattern == secret_match.pattern_name)
}

pub(crate) fn run_publish_secret_scan<'a>(
    secret_scans: impl IntoIterator<Item = &'a SecretScanResult>,
    pkg_json: &serde_json::Value,
    json_output: bool,
    allow_secrets: bool,
) -> Result<(), LpmError> {
    if allow_secrets {
        return Ok(());
    }

    let allowlist = parse_secret_scan_allowlist(pkg_json)?;

    let mut scanned_artifact = false;
    let mut blocking_matches = Vec::new();
    let mut warning_matches = Vec::new();
    let mut allowed_matches = Vec::new();
    let mut seen_matches: HashSet<(Option<String>, usize, String)> = HashSet::new();
    let mut files_scanned = 0usize;

    for secret_scan in secret_scans {
        scanned_artifact = true;
        files_scanned += secret_scan.files_scanned;
        if let Some(limit) = secret_scan.limit_exceeded {
            return Err(LpmError::Publish(format!(
                "publish secret scan stopped at the {limit} limit; the artifact was not published"
            )));
        }
        for secret_match in &secret_scan.matches {
            let dedup_key = (
                secret_match.file_path.clone(),
                secret_match.line,
                secret_match.pattern_name.clone(),
            );
            if !seen_matches.insert(dedup_key) {
                continue;
            }
            if is_allowlisted_match(secret_match, &allowlist) {
                allowed_matches.push(secret_match.clone());
                continue;
            }
            if is_downgraded_doc_or_test_match(secret_match) {
                warning_matches.push(secret_match.clone());
            } else {
                blocking_matches.push(secret_match.clone());
            }
        }
    }
    if !scanned_artifact {
        return Err(LpmError::Internal(
            "publish artifact was prepared without a secret scan".into(),
        ));
    }

    if !blocking_matches.is_empty() {
        let blocking_scan = SecretScanResult {
            matches: blocking_matches,
            files_scanned,
            limit_exceeded: None,
            incomplete_reason: None,
        };
        if json_output {
            println!(
                "{}",
                secret_scan_json_with_details(&blocking_scan, &warning_matches, &allowed_matches)
            );
        } else {
            emit_secret_scan_human(&blocking_scan);
            emit_allowed_secret_scan_note(&allowed_matches);
        }
        return Err(LpmError::ExitCode(1));
    }

    if !json_output {
        if !warning_matches.is_empty() {
            install_ui::warn_line(crate::install_ui::terminal_line!(
                "Secret scan found {} non-blocking {} in docs/tests",
                install_ui::status_ok(&warning_matches.len().to_string()),
                if warning_matches.len() == 1 {
                    "warning"
                } else {
                    "warnings"
                }
            ));
            for secret_match in &warning_matches {
                install_ui::detail_line(format_secret_match(secret_match));
            }
        }
        emit_allowed_secret_scan_note(&allowed_matches);
        install_ui::done("Secret scan passed");
    }
    Ok(())
}

fn emit_allowed_secret_scan_note(allowed_matches: &[SecretMatch]) {
    if allowed_matches.is_empty() {
        return;
    }
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "{} {} secret scan {} allowed by {}",
        install_ui::dim("note:"),
        allowed_matches.len(),
        if allowed_matches.len() == 1 {
            "finding"
        } else {
            "findings"
        },
        install_ui::cyan("lpm.secretScanAllow")
    ));
    for secret_match in allowed_matches {
        install_ui::detail_line(format_secret_match(secret_match));
    }
}

fn secret_match_json(m: &SecretMatch) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "pattern": m.pattern_name,
        "description": m.description,
        "line": m.line,
        "severity": m.severity,
    });
    if let Some(path) = m.file_path.as_deref() {
        entry["path"] = serde_json::json!(normalize_package_relative_path(path));
    }
    entry
}

#[cfg(test)]
pub(super) fn secret_scan_json(scan: &SecretScanResult) -> serde_json::Value {
    secret_scan_json_with_details(scan, &[], &[])
}

pub(super) fn secret_scan_json_with_details(
    scan: &SecretScanResult,
    warnings: &[SecretMatch],
    allowed: &[SecretMatch],
) -> serde_json::Value {
    let matches_json: Vec<serde_json::Value> = scan.matches.iter().map(secret_match_json).collect();

    let mut payload = serde_json::json!({
        "success": false,
        "error": "secret_scan_failed",
        "matches": matches_json,
        "hint": "Add a scoped entry in package.json under `lpm.secretScanAllow`: `{\"lpm\":{\"secretScanAllow\":[{\"path\":\"<file>\",\"pattern\":\"<pattern>\"}]}}`, or use --allow-secrets to bypass (not recommended)",
    });
    if !warnings.is_empty() {
        payload["warnings"] =
            serde_json::json!(warnings.iter().map(secret_match_json).collect::<Vec<_>>());
    }
    if !allowed.is_empty() {
        payload["allowed"] =
            serde_json::json!(allowed.iter().map(secret_match_json).collect::<Vec<_>>());
    }
    payload
}

pub(super) fn emit_secret_scan_human(scan: &SecretScanResult) {
    for line in format_secret_scan_human(scan) {
        match line {
            SecretScanLine::Warn(message) => install_ui::warn_line(message),
            SecretScanLine::Failed(message) => install_ui::failed_line(message),
            SecretScanLine::Detail(message) => install_ui::detail_line(message),
        }
    }
}

pub(super) fn format_secret_scan_human(scan: &SecretScanResult) -> Vec<SecretScanLine> {
    let mut lines = Vec::with_capacity(scan.matches.len() + 3);
    lines.push(SecretScanLine::Warn(crate::install_ui::terminal_line!(
        "Secret scan found {} potential {}",
        install_ui::status_ok(&scan.matches.len().to_string()),
        if scan.matches.len() == 1 {
            "leak"
        } else {
            "leaks"
        }
    )));

    for secret_match in &scan.matches {
        lines.push(SecretScanLine::Detail(format_secret_match(secret_match)));
    }

    lines.push(SecretScanLine::Failed(install_ui::TerminalLine::new(
        "Publish blocked. Remove secrets before publishing.",
    )));
    lines.push(SecretScanLine::Detail(crate::install_ui::terminal_line!(
        "  {} If these are false positives, add them to {} in package.json (e.g. {}) or use {}.",
        install_ui::dim("hint"),
        install_ui::cyan("lpm.secretScanAllow"),
        install_ui::dim(r#"{"lpm":{"secretScanAllow":[{"path":"<file>","pattern":"<pattern>"}]}}"#),
        install_ui::yellow("--allow-secrets")
    )));
    lines
}

pub(crate) fn format_secret_match(
    secret_match: &lpm_security::behavioral::secrets::SecretMatch,
) -> install_ui::TerminalLine {
    let location = if secret_match.line > 0 {
        install_ui::dim(&format!(":{}", secret_match.line))
    } else {
        install_ui::field("")
    };
    let pattern_name = lpm_common::sanitize_terminal_inline(&secret_match.pattern_name);
    let description = lpm_common::sanitize_terminal_inline(&secret_match.description);

    crate::install_ui::terminal_line!(
        "  {}{}  {}  {}",
        format_secret_severity(&secret_match.severity),
        location,
        install_ui::cyan(&pattern_name),
        &description
    )
}

pub(super) fn format_secret_severity(severity: &str) -> install_ui::TerminalFragment {
    match severity {
        "critical" => install_ui::red("critical"),
        "high" => install_ui::yellow("high"),
        _ => install_ui::dim(&lpm_common::sanitize_terminal_inline(severity)),
    }
}
