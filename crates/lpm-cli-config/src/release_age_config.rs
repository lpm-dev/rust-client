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
pub const GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY: &str =
    "minimum-release-age-allow-unverifiable-registries";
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
    /// Whether the active release-age cooldown is governed by managed policy.
    pub managed_cooldown_active: bool,
    /// Normalized registry hosts/host:ports allowed to omit publish timestamps
    /// (loaded from managed policy or user config only, never repo files).
    pub allow_unverifiable_registries: Vec<String>,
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
    pub allow_unverifiable_registries: Vec<String>,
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
    if lpm
        .minimum_release_age_allow_unverifiable_registries
        .is_some()
    {
        return Err(LpmError::Config(format!(
            "package.json `lpm.minimumReleaseAgeAllowUnverifiableRegistries` is not permitted in repository files; configure `{GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY}` in ~/.lpm/config.toml or managed security policy"
        )));
    }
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
    let allow_unverifiable_registries = match table.get(GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY) {
        Some(value) => parse_global_allow_unverifiable_registries_value(path, value)?,
        None => Vec::new(),
    };
    let minimum_release_age_policy = match table.get(GLOBAL_POLICY_KEY) {
        Some(value) => Some(parse_global_release_age_policy_value(path, value)?),
        None => None,
    };
    Ok(GlobalReleaseAgeConfig {
        minimum_release_age_secs,
        minimum_release_age_exclude,
        allow_unverifiable_registries,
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

fn parse_global_allow_unverifiable_registries_value(
    path: &Path,
    value: &toml::Value,
) -> Result<Vec<String>, LpmError> {
    let Some(entries) = value.as_array() else {
        return Err(LpmError::Config(format!(
            "{}: `{GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY}` must be an array of registry hosts or origins",
            path.display()
        )));
    };
    let raw: Result<Vec<_>, _> = entries
        .iter()
        .map(|entry| {
            entry.as_str().map(str::to_string).ok_or_else(|| {
                LpmError::Config(format!(
                    "{}: `{GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY}` entries must be strings",
                    path.display()
                ))
            })
        })
        .collect();
    validate_allow_unverifiable_registries(GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY, &raw?)
        .map_err(|err| LpmError::Config(format!("{}: {}", path.display(), err)))
}

pub fn normalize_unverifiable_registry_entry(source: &str, raw: &str) -> Result<String, LpmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('*') {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` is invalid: expected a registry host or origin URL (no wildcards)"
        )));
    }
    let has_scheme = trimmed.contains("://");
    let explicit_bare_port = (!has_scheme).then(|| {
        let stripped = trimmed.trim_end_matches('/');
        if let Some(rest) = stripped.strip_prefix('[') {
            rest.split_once("]:")
                .and_then(|(_, port)| port.parse::<u16>().ok())
        } else {
            stripped
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok())
        }
    });
    let parsed = if has_scheme {
        url::Url::parse(trimmed)
    } else {
        url::Url::parse(&format!("https://{trimmed}"))
    }
    .map_err(|err| {
        LpmError::Config(format!(
            "{source} entry `{raw}` is not a valid registry host or URL: {err}"
        ))
    })?;
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` must be an http(s) registry host or origin without credentials, query, or fragment"
        )));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` must not include a URL path (`{}`); specify the registry origin or host instead",
            parsed.path()
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` has no host"
        )));
    };
    let lower = host.to_ascii_lowercase();
    let canonical_host = lower.strip_suffix('.').unwrap_or(&lower);
    if canonical_host.is_empty() {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` has an empty host"
        )));
    }
    if lpm_common::is_public_npm_host(canonical_host) {
        return Err(LpmError::Config(format!(
            "{source} entry `{raw}` cannot allowlist the public npm registry (`{canonical_host}`)"
        )));
    }
    if has_scheme {
        return Ok(match parsed.port() {
            Some(port) => format!("{}://{canonical_host}:{port}", parsed.scheme()),
            None => format!("{}://{canonical_host}", parsed.scheme()),
        });
    }
    Ok(
        match explicit_bare_port.flatten().or_else(|| parsed.port()) {
            Some(port) => format!("{canonical_host}:{port}"),
            None => canonical_host.to_string(),
        },
    )
}

pub fn validate_allow_unverifiable_registries(
    source: &str,
    entries: &[String],
) -> Result<Vec<String>, LpmError> {
    let mut seen = HashSet::with_capacity(entries.len());
    let mut normalized = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = normalize_unverifiable_registry_entry(source, raw)?;
        if seen.insert(entry.clone()) {
            normalized.push(entry);
        }
    }
    Ok(normalized)
}

pub fn registry_host_label(registry_url: &str) -> String {
    let Ok(parsed) = url::Url::parse(registry_url.trim()) else {
        return registry_url.trim().to_string();
    };
    let Some(host) = parsed.host_str() else {
        return registry_url.trim().to_string();
    };
    let lower = host.to_ascii_lowercase();
    let canonical_host = lower.strip_suffix('.').unwrap_or(&lower);
    match parsed.port() {
        Some(port) => format!("{canonical_host}:{port}"),
        None => canonical_host.to_string(),
    }
}

pub fn registry_url_matches_allowlist(registry_url: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() || lpm_common::is_public_npm_origin(registry_url) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(registry_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    let canonical_host = lower.strip_suffix('.').unwrap_or(&lower);
    let effective_port = parsed.port_or_known_default();
    allowlist.iter().any(|allowed| {
        if allowed.contains("://") {
            let Ok(allowed_url) = url::Url::parse(allowed) else {
                return false;
            };
            let Some(allowed_host) = allowed_url.host_str() else {
                return false;
            };
            let allowed_lower = allowed_host.to_ascii_lowercase();
            let allowed_canonical = allowed_lower.strip_suffix('.').unwrap_or(&allowed_lower);
            return allowed_url.scheme() == parsed.scheme()
                && allowed_canonical == canonical_host
                && allowed_url.port_or_known_default() == effective_port;
        }
        let (allowed_host, allowed_port) = if let Some(rest) = allowed.strip_prefix('[') {
            match rest.split_once("]:") {
                Some((h, p)) => (format!("[{h}]"), p.parse::<u16>().ok()),
                None => (allowed.clone(), None),
            }
        } else if let Some((h, p)) = allowed.rsplit_once(':') {
            match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => (allowed.clone(), None),
            }
        } else {
            (allowed.clone(), None)
        };
        if allowed_host != canonical_host {
            return false;
        }
        match allowed_port {
            Some(port) => effective_port == Some(port),
            None => true,
        }
    })
}

fn split_bare_host_port(entry: &str) -> (String, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (format!("[{h}]"), p.parse::<u16>().ok()),
            None => (entry.to_string(), None),
        }
    } else if let Some((h, p)) = entry.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => (h.to_string(), Some(port)),
            Err(_) => (entry.to_string(), None),
        }
    } else {
        (entry.to_string(), None)
    }
}

/// Returns whether normalized allowlist entry `candidate` is equal to or
/// narrower than an entry in `allowed` (e.g., a bare-host entry covers origin
/// URLs and `host:port` entries for that host).
pub fn allowlist_entry_covered_by(candidate: &str, allowed: &[String]) -> bool {
    if allowed.iter().any(|entry| entry == candidate) {
        return true;
    }
    if candidate.contains("://") {
        return registry_url_matches_allowlist(candidate, allowed);
    }
    let (cand_host, cand_port) = split_bare_host_port(candidate);
    allowed.iter().any(|entry| {
        if entry.contains("://") {
            return false;
        }
        let (allowed_host, allowed_port) = split_bare_host_port(entry);
        allowed_host == cand_host && (allowed_port.is_none() || allowed_port == cand_port)
    })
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
    fn unverifiable_registry_allowlist_rejects_paths_and_public_npm_and_preserves_scheme_port() {
        assert!(
            normalize_unverifiable_registry_entry("test", "https://artifactory.corp/npm/repo")
                .is_err()
        );
        for public in [
            "registry.npmjs.org",
            "https://registry.npmjs.org/",
            "registry.npmjs.com",
            "https://registry.yarnpkg.com:443",
            "REGISTRY.NPMJS.ORG.",
        ] {
            assert!(
                normalize_unverifiable_registry_entry("test", public).is_err(),
                "{public} must be rejected"
            );
        }

        let http_entry =
            normalize_unverifiable_registry_entry("test", "http://npm.corp.example:80/").unwrap();
        let https_entry =
            normalize_unverifiable_registry_entry("test", "https://npm.corp.example:443/").unwrap();
        assert_eq!(http_entry, "http://npm.corp.example");
        assert_eq!(https_entry, "https://npm.corp.example");
        assert_ne!(http_entry, https_entry);

        assert!(registry_url_matches_allowlist(
            "http://npm.corp.example:80/pkg",
            std::slice::from_ref(&http_entry)
        ));
        assert!(!registry_url_matches_allowlist(
            "https://npm.corp.example/pkg",
            std::slice::from_ref(&http_entry)
        ));
        assert!(!registry_url_matches_allowlist(
            "https://registry.npmjs.org/",
            &["registry.npmjs.org".to_string()]
        ));

        let bare_port =
            normalize_unverifiable_registry_entry("test", "npm.corp.example:443").unwrap();
        assert_eq!(bare_port, "npm.corp.example:443");
        assert!(registry_url_matches_allowlist(
            "https://npm.corp.example/",
            std::slice::from_ref(&bare_port)
        ));
        assert!(!registry_url_matches_allowlist(
            "http://npm.corp.example/",
            std::slice::from_ref(&bare_port)
        ));

        let managed_bare = vec!["npm.corp.example".to_string()];
        assert!(allowlist_entry_covered_by(
            "https://npm.corp.example",
            &managed_bare
        ));
        assert!(allowlist_entry_covered_by(
            "http://npm.corp.example:4873",
            &managed_bare
        ));
        assert!(allowlist_entry_covered_by(
            "npm.corp.example:443",
            &managed_bare
        ));
        assert!(!allowlist_entry_covered_by(
            "https://other.corp.example",
            &managed_bare
        ));

        let managed_https_only = vec!["https://npm.corp.example".to_string()];
        assert!(allowlist_entry_covered_by(
            "https://npm.corp.example",
            &managed_https_only
        ));
        assert!(!allowlist_entry_covered_by(
            "npm.corp.example",
            &managed_https_only
        ));
        assert!(!allowlist_entry_covered_by(
            "http://npm.corp.example",
            &managed_https_only
        ));
    }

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
