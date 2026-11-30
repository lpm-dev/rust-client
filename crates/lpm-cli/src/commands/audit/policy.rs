#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum AuditLevel {
    #[value(alias = "low")]
    Info,
    #[value(alias = "medium")]
    Moderate,
    High,
    Critical,
}

/// Convert a severity string to a numeric level for comparison.
/// Higher = more severe.
pub(super) fn severity_level(severity: &str) -> u8 {
    match severity.to_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "moderate" | "medium" => 2,
        "info" | "low" => 1,
        _ => 0,
    }
}

/// Get the minimum severity level from a --level flag value.
pub(super) fn min_severity_level(level: AuditLevel) -> u8 {
    match level {
        AuditLevel::Critical => 4,
        AuditLevel::High => 3,
        AuditLevel::Moderate => 2,
        AuditLevel::Info => 1,
    }
}

// ─── Main audit entry point ─────────────────────────────────────────────────

/// CI exit code policy for `--fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum FailPolicy {
    /// Exit non-zero only for confirmed vulnerabilities (OSV/registry).
    #[value(alias = "vulnerability", alias = "vulnerabilities")]
    Vuln,
    /// Exit non-zero only for critical/high behavioral flags.
    #[value(alias = "behavioral", alias = "behaviour")]
    Behavior,
    /// Exit non-zero only for hardcoded secret findings from `--secrets` mode.
    #[value(alias = "secret")]
    Secrets,
    /// Exit non-zero for either (default).
    All,
}
