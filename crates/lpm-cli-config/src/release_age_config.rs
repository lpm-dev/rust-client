//! Pure release-age cooldown config schema, duration parser, and TOML/manifest
//! readers.

use lpm_common::LpmError;
use std::collections::HashSet;
use std::path::Path;

/// Default cooldown window when nothing else is configured.
pub const DEFAULT_MIN_RELEASE_AGE_SECS: u64 = lpm_common::DEFAULT_MIN_RELEASE_AGE_SECS;

/// TOML key in `~/.lpm/config.toml` holding the global override.
pub const GLOBAL_KEY: &str = "minimum-release-age-secs";
pub const GLOBAL_EXCLUDE_KEY: &str = "minimum-release-age-exclude";
pub const GLOBAL_POLICY_KEY: &str = "release-age-policy";

/// A minimum release age as people read it: `off`, `3d`, `12h`, or `90s`.
pub fn describe_minimum_release_age(secs: u64) -> String {
    if secs == 0 {
        return "off".to_string();
    }
    if secs.is_multiple_of(86_400) {
        return format!("{}d", secs / 86_400);
    }
    if secs.is_multiple_of(3_600) {
        return format!("{}h", secs / 3_600);
    }
    format!("{secs}s")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAgeConfig {
    pub minimum_release_age_secs: u64,
    pub minimum_release_age_exclude: Vec<String>,
    pub minimum_release_age_policy: ReleaseAgePolicy,
    /// Whether versions younger than `minimum_release_age_secs` fail install
    /// when no older version satisfies the range (`true` by default; `false`
    /// only when pnpm's `minimumReleaseAgeStrict: false` is set and no
    /// authorized LPM floor is active).
    pub release_age_strict: bool,
    /// Whether versions a lockfile already has must be this old too.
    pub checks_locked_versions: bool,
    /// The npm or pnpm setting the age comes from, when LPM has none.
    pub package_manager_setting: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReleaseAgePolicy {
    #[default]
    Direct,
    Strict,
}

impl ReleaseAgePolicy {
    pub fn parse(source: &str, raw: &str) -> Result<Self, LpmError> {
        match raw {
            "direct" | "default" => Ok(Self::Direct),
            "strict" => Ok(Self::Strict),
            _ => Err(LpmError::Config(format!(
                "{source} must be one of: direct | strict"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Strict => "strict",
        }
    }

    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }

    pub const fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::Strict => 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalReleaseAgeConfig {
    pub minimum_release_age_secs: Option<u64>,
    pub minimum_release_age_exclude: Vec<String>,
    pub minimum_release_age_policy: Option<ReleaseAgePolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageReleaseAgeConfig {
    pub minimum_release_age_secs: Option<u64>,
    pub minimum_release_age_exclude: Vec<String>,
    pub minimum_release_age_policy: Option<ReleaseAgePolicy>,
}

/// Parse the `--min-release-age=<dur>` CLI argument into a seconds count.
pub fn parse_duration(input: &str) -> Result<u64, LpmError> {
    if input.is_empty() {
        return Err(LpmError::Config(
            "release-age duration must not be empty (expected `<N>m`, `<N>h`, `<N>d`, or `<N>` seconds)"
                .into(),
        ));
    }
    if input.trim() != input {
        return Err(LpmError::Config(format!(
            "release-age duration `{input}` must not contain surrounding whitespace"
        )));
    }

    if let Some(minutes_str) = input.strip_suffix('m') {
        let minutes = parse_scalar(minutes_str, input)?;
        minutes
            .checked_mul(60)
            .ok_or_else(|| overflow_err(input, "minutes"))
    } else if let Some(hours_str) = input.strip_suffix('h') {
        let hours = parse_scalar(hours_str, input)?;
        hours
            .checked_mul(3600)
            .ok_or_else(|| overflow_err(input, "hours"))
    } else if let Some(days_str) = input.strip_suffix('d') {
        let days = parse_scalar(days_str, input)?;
        days.checked_mul(86400)
            .ok_or_else(|| overflow_err(input, "days"))
    } else if input
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        Err(LpmError::Config(format!(
            "release-age duration `{input}` has an unsupported unit (expected `m`, `h`, `d`, or plain seconds)"
        )))
    } else {
        parse_scalar(input, input)
    }
}

fn parse_scalar(scalar: &str, original: &str) -> Result<u64, LpmError> {
    if scalar.is_empty() {
        return Err(LpmError::Config(format!(
            "release-age duration `{original}` has no numeric value (expected `<N>m`, `<N>h`, `<N>d`, or `<N>` seconds)"
        )));
    }
    if scalar.starts_with('-') {
        return Err(LpmError::Config(format!(
            "release-age duration `{original}` must be non-negative"
        )));
    }
    // `u64::from_str` silently accepts a leading `+`; reject it explicitly so
    // `+5h` doesn't quietly mean `5h`.
    if scalar.starts_with('+') {
        return Err(LpmError::Config(format!(
            "release-age duration `{original}` is not a valid non-negative integer (expected `<N>h`, `<N>d`, or `<N>` seconds)"
        )));
    }
    scalar.parse::<u64>().map_err(|_| {
        LpmError::Config(format!(
            "release-age duration `{original}` is not a valid non-negative integer (expected `<N>h`, `<N>d`, or `<N>` seconds)"
        ))
    })
}

fn overflow_err(input: &str, unit: &str) -> LpmError {
    LpmError::Config(format!(
        "release-age duration `{input}` overflows when converting {unit} to seconds"
    ))
}

/// Parse a string as a non-negative `u64`, rejecting explicit sign prefixes.
pub fn parse_strict_u64_string(s: &str) -> Option<u64> {
    if s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    s.parse::<u64>().ok()
}

pub fn package_release_age_config_from_package(
    pkg: &lpm_workspace::PackageJson,
) -> Result<Option<PackageReleaseAgeConfig>, LpmError> {
    let Some(lpm) = pkg.lpm.as_ref() else {
        return Ok(None);
    };
    Ok(Some(PackageReleaseAgeConfig {
        minimum_release_age_secs: lpm.minimum_release_age,
        minimum_release_age_exclude: validate_release_age_excludes(
            "package.json lpm.minimumReleaseAgeExclude",
            &lpm.minimum_release_age_exclude,
        )?,
        minimum_release_age_policy: lpm
            .minimum_release_age_policy
            .as_deref()
            .map(|raw| ReleaseAgePolicy::parse("package.json lpm.minimumReleaseAgePolicy", raw))
            .transpose()?,
    }))
}

pub fn read_package_json_release_age_config(
    pkg_json_path: &Path,
) -> Result<Option<PackageReleaseAgeConfig>, LpmError> {
    let Ok(pkg) = lpm_workspace::read_package_json(pkg_json_path) else {
        return Ok(None);
    };
    package_release_age_config_from_package(&pkg)
}

#[cfg(any(test, feature = "test-support"))]
pub fn read_global_min_age_from_file(path: &Path) -> Result<Option<u64>, LpmError> {
    Ok(read_global_release_age_config_from_file(path)?.minimum_release_age_secs)
}

#[cfg(any(test, feature = "test-support"))]
pub fn read_global_release_age_config_from_file(
    path: &Path,
) -> Result<GlobalReleaseAgeConfig, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(GlobalReleaseAgeConfig::default());
        }
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    let parsed: toml::Value = toml::from_str(&raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;
    let table = match parsed {
        toml::Value::Table(t) => t,
        _ => {
            return Err(LpmError::Config(format!(
                "{} must be a TOML table at the top level",
                path.display()
            )));
        }
    };
    parse_global_release_age_config_from_table(path, &table)
}

pub fn parse_global_release_age_config_from_table(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<GlobalReleaseAgeConfig, LpmError> {
    let minimum_release_age_secs = match table.get(GLOBAL_KEY) {
        Some(value) => Some(parse_global_min_age_value(path, value)?),
        None => None,
    };
    let minimum_release_age_exclude = match table.get(GLOBAL_EXCLUDE_KEY) {
        Some(value) => parse_global_release_age_exclude_value(path, value)?,
        None => Vec::new(),
    };
    let minimum_release_age_policy = match table.get(GLOBAL_POLICY_KEY) {
        Some(value) => Some(parse_global_release_age_policy_value(path, value)?),
        None => None,
    };
    Ok(GlobalReleaseAgeConfig {
        minimum_release_age_secs,
        minimum_release_age_exclude,
        minimum_release_age_policy,
    })
}

fn parse_global_min_age_value(path: &Path, value: &toml::Value) -> Result<u64, LpmError> {
    match value {
        toml::Value::Integer(i) => u64::try_from(*i).map_err(|_| {
            LpmError::Config(format!(
                "{}: `{GLOBAL_KEY}` must be a non-negative integer (seconds), got {i}",
                path.display()
            ))
        }),
        toml::Value::String(s) => parse_strict_u64_string(s).ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `{GLOBAL_KEY}` must be a non-negative integer (seconds) or a string \
                 parseable as one (e.g. \"86400\"), got \"{s}\"",
                path.display()
            ))
        }),
        other => Err(LpmError::Config(format!(
            "{}: `{GLOBAL_KEY}` must be a non-negative integer (seconds), got {other}",
            path.display()
        ))),
    }
}

fn parse_global_release_age_exclude_value(
    path: &Path,
    value: &toml::Value,
) -> Result<Vec<String>, LpmError> {
    let Some(entries) = value.as_array() else {
        return Err(LpmError::Config(format!(
            "{}: `{GLOBAL_EXCLUDE_KEY}` must be an array of exact package names",
            path.display()
        )));
    };
    let raw: Result<Vec<_>, _> = entries
        .iter()
        .map(|entry| {
            entry.as_str().map(str::to_string).ok_or_else(|| {
                LpmError::Config(format!(
                    "{}: `{GLOBAL_EXCLUDE_KEY}` entries must be strings",
                    path.display()
                ))
            })
        })
        .collect();
    validate_release_age_excludes(GLOBAL_EXCLUDE_KEY, &raw?)
}

fn parse_global_release_age_policy_value(
    path: &Path,
    value: &toml::Value,
) -> Result<ReleaseAgePolicy, LpmError> {
    let Some(raw) = value.as_str() else {
        return Err(LpmError::Config(format!(
            "{}: `{GLOBAL_POLICY_KEY}` must be a string (`direct` or `strict`)",
            path.display()
        )));
    };
    ReleaseAgePolicy::parse(GLOBAL_POLICY_KEY, raw)
        .map_err(|err| LpmError::Config(format!("{}: {}", path.display(), err)))
}

pub fn validate_release_age_excludes(
    source: &str,
    excludes: &[String],
) -> Result<Vec<String>, LpmError> {
    let mut seen = HashSet::with_capacity(excludes.len());
    let mut normalized = Vec::with_capacity(excludes.len());
    for raw in excludes {
        let exclude = lpm_semver::parse_policy_exclusion_selector(raw).map_err(|detail| {
            LpmError::Config(format!(
                "{source} entry `{raw}` is invalid: {detail}; expected a package name, exact package version, or `@scope/*`"
            ))
        })?;
        let normalized_exclude = exclude.to_string();
        if seen.insert(normalized_exclude.clone()) {
            normalized.push(normalized_exclude);
        }
    }
    Ok(normalized)
}

pub fn extend_unique_excludes(target: &mut Vec<String>, source: Vec<String>) {
    if source.is_empty() {
        return;
    }
    let mut seen: HashSet<String> = target.iter().cloned().collect();
    target.reserve(source.len());
    for package in source {
        if seen.insert(package.clone()) {
            target.push(package);
        }
    }
}

/// Whether `requested` is covered by at least one selector in `allowlist`
/// under selector subsumption (`@acme/*` covers `@acme/*`, `@acme/ui`, and
/// `@acme/ui@1.0.0`; `tool` covers `tool` and `tool@1.2.3`; narrower never
/// covers broader).
pub fn exclusion_selector_covered_by_allowlist(requested: &str, allowlist: &[String]) -> bool {
    let Ok(requested_sel) = lpm_semver::parse_policy_exclusion_selector(requested) else {
        return false;
    };
    allowlist.iter().any(|allowed| {
        lpm_semver::parse_policy_exclusion_selector(allowed)
            .is_ok_and(|allowed_sel| selector_covers(&allowed_sel, &requested_sel))
    })
}

fn selector_covers(
    wider: &lpm_semver::PolicyExclusionSelector<'_>,
    entry: &lpm_semver::PolicyExclusionSelector<'_>,
) -> bool {
    use lpm_semver::PolicyExclusionSelector::{Package, Scope, Version};
    match (wider, entry) {
        (Scope(wider_scope), Scope(entry_scope)) => wider_scope == entry_scope,
        (Scope(scope), Package(package) | Version { package, .. }) => package
            .strip_prefix(scope)
            .is_some_and(|rest| rest.starts_with('/')),
        (
            Package(wider_pkg),
            Package(entry_pkg)
            | Version {
                package: entry_pkg, ..
            },
        ) => wider_pkg == entry_pkg,
        (
            Version {
                package: wp,
                version: wv,
            },
            Version {
                package: ep,
                version: ev,
            },
        ) => wp == ep && wv == ev,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusion_selector_subsumption_allows_narrower_and_rejects_broader() {
        let scope_allowlist = vec!["@acme/*".to_string()];
        assert!(exclusion_selector_covered_by_allowlist(
            "@acme/*",
            &scope_allowlist
        ));
        assert!(exclusion_selector_covered_by_allowlist(
            "@acme/ui",
            &scope_allowlist
        ));
        assert!(exclusion_selector_covered_by_allowlist(
            "@acme/ui@1.0.0",
            &scope_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "@acme2/ui",
            &scope_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "acme",
            &scope_allowlist
        ));

        let pkg_allowlist = vec!["tool".to_string()];
        assert!(exclusion_selector_covered_by_allowlist(
            "tool",
            &pkg_allowlist
        ));
        assert!(exclusion_selector_covered_by_allowlist(
            "tool@1.2.3",
            &pkg_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "@tool/*",
            &pkg_allowlist
        ));

        let exact_allowlist = vec!["@acme/ui@1.0.0".to_string(), "tool@1.2.3".to_string()];
        assert!(exclusion_selector_covered_by_allowlist(
            "@acme/ui@1.0.0",
            &exact_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "@acme/ui",
            &exact_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "@acme/*",
            &exact_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "tool",
            &exact_allowlist
        ));
        assert!(!exclusion_selector_covered_by_allowlist(
            "tool@1.2.4",
            &exact_allowlist
        ));
    }
}
