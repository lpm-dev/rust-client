use std::collections::{HashMap, HashSet};

use lpm_common::Timestamp;
use serde::Deserialize;

/// Parsed `package.json > lpm > audit` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditConfig {
    pub fail_on_expired_ignores: bool,
    pub ignore: Vec<AuditIgnoreRule>,
}

/// Expiry timestamp for an [`AuditIgnoreRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditIgnoreExpiry {
    pub raw: String,
    pub expires_at_unix: i64,
}

impl AuditIgnoreExpiry {
    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        now_unix >= self.expires_at_unix
    }
}

/// Package scope selector on an [`AuditIgnoreRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditIgnorePackageSelector {
    Name(String),
    Exact { name: String, version: String },
}

impl AuditIgnorePackageSelector {
    pub fn matches(&self, package: &str, version: &str) -> bool {
        match self {
            Self::Name(name) => name == package,
            Self::Exact {
                name,
                version: exact,
            } => name == package && exact == version,
        }
    }

    pub fn package_name(&self) -> &str {
        match self {
            Self::Name(name) | Self::Exact { name, .. } => name.as_str(),
        }
    }

    pub fn raw(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Exact { name, version } => format!("{name}@{version}"),
        }
    }
}

/// Where an [`AuditIgnoreRule`] was declared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuditIgnoreOrigin {
    #[default]
    Local,
    WorkspaceRoot,
}

/// One advisory ignore rule in `package.json > lpm > audit > ignore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditIgnoreRule {
    pub id: String,
    pub reason: Option<String>,
    pub expires: Option<AuditIgnoreExpiry>,
    pub packages: Vec<AuditIgnorePackageSelector>,
    pub shorthand: bool,
    pub origin: AuditIgnoreOrigin,
}

impl AuditIgnoreRule {
    pub fn matches_advisory(&self, id: &str, aliases: &[String]) -> bool {
        self.id.eq_ignore_ascii_case(id)
            || aliases
                .iter()
                .any(|alias| self.id.eq_ignore_ascii_case(alias))
    }

    pub fn matches_package(&self, package: &str, version: &str) -> bool {
        self.packages.is_empty()
            || self
                .packages
                .iter()
                .any(|selector| selector.matches(package, version))
    }

    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        self.expires
            .as_ref()
            .is_some_and(|expiry| expiry.is_expired_at(now_unix))
    }

    pub fn is_unscoped_and_active_at(&self, now_unix: i64) -> bool {
        self.packages.is_empty() && !self.is_expired_at(now_unix)
    }

    pub fn missing_metadata(&self) -> bool {
        self.reason.is_none() || self.expires.is_none()
    }
}

/// Extracted advisory IDs from `package.json > pnpm > auditConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PnpmAuditConfigIds {
    pub ignore_ghsas: Vec<String>,
    pub ignore_cves: Vec<String>,
    pub invalid_shapes: Vec<String>,
}

impl PnpmAuditConfigIds {
    pub fn is_empty(&self) -> bool {
        self.ignore_ghsas.is_empty()
            && self.ignore_cves.is_empty()
            && self.invalid_shapes.is_empty()
    }

    pub fn all_ids(&self) -> impl Iterator<Item = &str> {
        self.ignore_ghsas
            .iter()
            .chain(self.ignore_cves.iter())
            .map(String::as_str)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuditConfig {
    #[serde(default)]
    fail_on_expired_ignores: bool,
    #[serde(default)]
    ignore: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuditIgnoreRule {
    id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expires: Option<String>,
    #[serde(default)]
    packages: Option<Vec<String>>,
}

/// Strictly parse `package.json > lpm > audit`.
pub fn parse_audit_config(value: Option<&serde_json::Value>) -> Result<AuditConfig, String> {
    let Some(value) = value else {
        return Ok(AuditConfig::default());
    };
    if !value.is_object() {
        return Err(
            "invalid `package.json > lpm > audit`: expected a JSON object with optional `ignore` and `failOnExpiredIgnores` fields"
                .to_owned(),
        );
    }
    let raw: RawAuditConfig = serde_json::from_value(value.clone())
        .map_err(|err| format!("invalid `package.json > lpm > audit`: {err}"))?;

    let mut rules = Vec::with_capacity(raw.ignore.len());
    let mut seen_exact: HashSet<(String, Vec<String>)> = HashSet::with_capacity(raw.ignore.len());

    for (idx, entry) in raw.ignore.into_iter().enumerate() {
        let rule = match entry {
            serde_json::Value::String(raw_id) => {
                let id = validate_advisory_id(&raw_id, idx)?;
                AuditIgnoreRule {
                    id,
                    reason: None,
                    expires: None,
                    packages: Vec::new(),
                    shorthand: true,
                    origin: AuditIgnoreOrigin::Local,
                }
            }
            serde_json::Value::Object(ref map) => {
                for field in ["packages", "expires", "reason"] {
                    if map.get(field).is_some_and(serde_json::Value::is_null) {
                        return Err(format!(
                            "invalid `lpm.audit.ignore[{idx}].{field}`: null is not allowed; omit `{field}` instead"
                        ));
                    }
                }
                let obj: RawAuditIgnoreRule = serde_json::from_value(entry)
                    .map_err(|err| format!("invalid `lpm.audit.ignore[{idx}]`: {err}"))?;
                let id = validate_advisory_id(&obj.id, idx)?;
                let reason = match obj.reason {
                    Some(raw_reason) => {
                        let trimmed = raw_reason.trim();
                        if trimmed.is_empty() {
                            return Err(format!(
                                "invalid `lpm.audit.ignore[{idx}].reason`: must not be empty"
                            ));
                        }
                        Some(trimmed.to_owned())
                    }
                    None => None,
                };
                let expires = match obj.expires {
                    Some(raw_expires) => Some(parse_ignore_expiry(&raw_expires, idx)?),
                    None => None,
                };
                let mut packages = Vec::new();
                if let Some(raw_packages) = obj.packages {
                    if raw_packages.is_empty() {
                        return Err(format!(
                            "invalid `lpm.audit.ignore[{idx}].packages`: must not be empty; omit `packages` to ignore across all packages"
                        ));
                    }
                    packages.reserve(raw_packages.len());
                    let mut seen_pkgs = HashSet::with_capacity(raw_packages.len());
                    for raw_pkg in raw_packages {
                        let parsed = parse_package_selector(&raw_pkg, idx)?;
                        let canonical = parsed.raw();
                        if !seen_pkgs.insert(canonical.clone()) {
                            return Err(format!(
                                "invalid `lpm.audit.ignore[{idx}].packages`: duplicate selector `{canonical}`"
                            ));
                        }
                        packages.push(parsed);
                    }
                }
                AuditIgnoreRule {
                    id,
                    reason,
                    expires,
                    packages,
                    shorthand: false,
                    origin: AuditIgnoreOrigin::Local,
                }
            }
            _ => {
                return Err(format!(
                    "invalid `lpm.audit.ignore[{idx}]`: expected an advisory ID string or ignore rule object"
                ));
            }
        };

        let dedup_key = rule_dedup_key(&rule);
        if !seen_exact.insert(dedup_key) {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}]`: duplicate ignore entry for `{}`",
                rule.id
            ));
        }
        rules.push(rule);
    }

    Ok(AuditConfig {
        fail_on_expired_ignores: raw.fail_on_expired_ignores,
        ignore: rules,
    })
}

fn rule_dedup_key(rule: &AuditIgnoreRule) -> (String, Vec<String>) {
    let mut pkgs: Vec<String> = rule
        .packages
        .iter()
        .map(AuditIgnorePackageSelector::raw)
        .collect();
    pkgs.sort();
    (rule.id.to_ascii_uppercase(), pkgs)
}

/// Merge a workspace root audit config with a member project audit config.
///
/// Identical duplicate entries deduplicate (retaining [`AuditIgnoreOrigin::Local`]
/// because the member explicitly declared the rule). Conflicting declarations for
/// the same `(id, packages)` key with different `expires` or `reason` fail closed
/// so neither side can silently hide an expiry or override metadata.
pub fn merge_audit_configs(root: AuditConfig, member: AuditConfig) -> Result<AuditConfig, String> {
    let mut ignore: Vec<AuditIgnoreRule> = root
        .ignore
        .into_iter()
        .map(|mut rule| {
            rule.origin = AuditIgnoreOrigin::WorkspaceRoot;
            rule
        })
        .collect();
    let mut by_key: HashMap<(String, Vec<String>), usize> = ignore
        .iter()
        .enumerate()
        .map(|(idx, rule)| (rule_dedup_key(rule), idx))
        .collect();

    for mut rule in member.ignore {
        rule.origin = AuditIgnoreOrigin::Local;
        let key = rule_dedup_key(&rule);
        if let Some(&existing_idx) = by_key.get(&key) {
            let existing = &mut ignore[existing_idx];
            let same_expiry = existing.expires.as_ref().map(|e| e.expires_at_unix)
                == rule.expires.as_ref().map(|e| e.expires_at_unix);
            let same_reason = existing.reason == rule.reason;
            if !same_expiry || !same_reason {
                return Err(format!(
                    "conflicting `lpm.audit.ignore` entry for `{}` between workspace root and member manifest (different `expires` or `reason`); reconcile the duplicate rule",
                    rule.id
                ));
            }
            existing.origin = AuditIgnoreOrigin::Local;
        } else {
            let idx = ignore.len();
            ignore.push(rule);
            by_key.insert(key, idx);
        }
    }
    Ok(AuditConfig {
        fail_on_expired_ignores: root.fail_on_expired_ignores || member.fail_on_expired_ignores,
        ignore,
    })
}

/// Extract `pnpm.auditConfig.{ignoreGhsas, ignoreCves}` entries for drift detection and `lpm migrate`.
pub fn extract_pnpm_audit_config_ids(value: &serde_json::Value) -> PnpmAuditConfigIds {
    let mut out = PnpmAuditConfigIds::default();
    if value.is_null() {
        return out;
    }
    let Some(obj) = value.as_object() else {
        out.invalid_shapes.push("auditConfig:<wrong-shape>".into());
        return out;
    };
    for (field, target) in [
        ("ignoreGhsas", &mut out.ignore_ghsas),
        ("ignoreCves", &mut out.ignore_cves),
    ] {
        let Some(raw) = obj.get(field) else {
            continue;
        };
        let Some(arr) = raw.as_array() else {
            out.invalid_shapes.push(format!("{field}:<wrong-shape>"));
            continue;
        };
        for item in arr {
            if let Some(id) = item.as_str() {
                let trimmed = id.trim();
                if !trimmed.is_empty() {
                    target.push(trimmed.to_owned());
                }
            } else {
                out.invalid_shapes.push(format!("{field}:<non-string>"));
            }
        }
    }
    out
}

pub fn is_valid_advisory_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.len() < 4 || trimmed.len() > 128 || trimmed != id {
        return false;
    }
    let Some((prefix, rest)) = trimmed.split_once('-') else {
        return false;
    };
    if prefix.len() < 2 || rest.is_empty() {
        return false;
    }
    prefix.bytes().all(|b| b.is_ascii_alphabetic())
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && rest.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn validate_advisory_id(raw: &str, idx: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if !is_valid_advisory_id(trimmed) {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].id` `{raw}`: expected an advisory ID such as `GHSA-...` or `CVE-...`"
        ));
    }
    Ok(trimmed.to_owned())
}

fn parse_ignore_expiry(raw: &str, idx: usize) -> Result<AuditIgnoreExpiry, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].expires`: must not be empty"
        ));
    }
    if is_strict_iso_date(trimmed) {
        let start_of_day =
            Timestamp::parse_rfc3339(&format!("{trimmed}T00:00:00Z")).map_err(|_| {
                format!(
                    "invalid `lpm.audit.ignore[{idx}].expires` `{raw}`: not a valid calendar date"
                )
            })?;
        // A YYYY-MM-DD date stays active through the end of that UTC day and expires at midnight of the next UTC day.
        let expires_at_unix = start_of_day
            .unix_seconds()
            .checked_add(86_400)
            .ok_or_else(|| {
                format!("invalid `lpm.audit.ignore[{idx}].expires` `{raw}`: date is out of range")
            })?;
        return Ok(AuditIgnoreExpiry {
            raw: trimmed.to_owned(),
            expires_at_unix,
        });
    }
    let ts = Timestamp::parse_rfc3339(trimmed).map_err(|err| {
        format!(
            "invalid `lpm.audit.ignore[{idx}].expires` `{raw}`: expected `YYYY-MM-DD` or RFC 3339 timestamp with timezone offset ({err})"
        )
    })?;
    Ok(AuditIgnoreExpiry {
        raw: trimmed.to_owned(),
        expires_at_unix: ts.unix_seconds(),
    })
}

fn is_strict_iso_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
}

fn parse_package_selector(raw: &str, idx: usize) -> Result<AuditIgnorePackageSelector, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: must not be empty or padded with whitespace"
        ));
    }
    if trimmed.contains('*') {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: wildcards are not supported; use `<name>` or `<name>@<exact-version>`"
        ));
    }
    let split_at = if let Some(rest) = trimmed.strip_prefix('@') {
        let Some(slash) = rest.find('/') else {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: scoped package must have form `@scope/name` or `@scope/name@version`"
            ));
        };
        rest[slash + 1..]
            .find('@')
            .map(|offset| 1 + slash + 1 + offset)
    } else {
        trimmed.find('@')
    };

    if let Some(at_pos) = split_at {
        let name = &trimmed[..at_pos];
        let version = &trimmed[at_pos + 1..];
        validate_npm_package_name(name, raw, idx)?;
        let Ok(parsed) = lpm_semver::Version::parse(version) else {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: `{version}` is not an exact semantic version"
            ));
        };
        let canonical = parsed.to_string();
        if canonical != version {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: `{version}` must be a canonical exact semantic version (use `{canonical}`)"
            ));
        }
        Ok(AuditIgnorePackageSelector::Exact {
            name: name.to_owned(),
            version: canonical,
        })
    } else {
        validate_npm_package_name(trimmed, raw, idx)?;
        Ok(AuditIgnorePackageSelector::Name(trimmed.to_owned()))
    }
}

fn validate_npm_package_name(name: &str, raw: &str, idx: usize) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 214
        || name.starts_with('.')
        || name.starts_with('_')
        || name.contains("..")
        || name.contains('\\')
        || !name.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: invalid package name"
        ));
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: invalid scoped package name"
            ));
        };
        if scope.is_empty()
            || pkg.is_empty()
            || scope.starts_with('.')
            || scope.starts_with('_')
            || pkg.starts_with('.')
            || pkg.starts_with('_')
            || pkg.contains('/')
            || pkg.contains('@')
        {
            return Err(format!(
                "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: invalid scoped package name"
            ));
        }
    } else if name.contains('/') || name.contains('@') {
        return Err(format!(
            "invalid `lpm.audit.ignore[{idx}].packages` entry `{raw}`: invalid package name"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_audit_config_accepts_shorthand_and_structured_rules() {
        let val = json!({
            "failOnExpiredIgnores": true,
            "ignore": [
                "GHSA-abcd-efgh-ijkl",
                {
                    "id": "CVE-2026-12345",
                    "reason": "ReDoS unreachable; input capped at 1KB",
                    "expires": "2027-03-01",
                    "packages": ["minimatch@3.1.2", "@scope/pkg"]
                }
            ]
        });
        let cfg = parse_audit_config(Some(&val)).expect("valid audit config");
        assert!(cfg.fail_on_expired_ignores);
        assert_eq!(cfg.ignore.len(), 2);
        assert!(cfg.ignore[0].shorthand);
        assert!(cfg.ignore[0].missing_metadata());
        assert!(!cfg.ignore[1].shorthand);
        assert!(!cfg.ignore[1].missing_metadata());
        assert!(cfg.ignore[1].matches_advisory("GHSA-other", &["CVE-2026-12345".into()]));
        assert!(cfg.ignore[1].matches_package("minimatch", "3.1.2"));
        assert!(!cfg.ignore[1].matches_package("minimatch", "3.1.3"));
        assert!(cfg.ignore[1].matches_package("@scope/pkg", "1.0.0"));
        let on_expiry_day = Timestamp::parse_rfc3339("2027-03-01T23:59:59Z")
            .unwrap()
            .unix_seconds();
        let next_day = Timestamp::parse_rfc3339("2027-03-02T00:00:00Z")
            .unwrap()
            .unix_seconds();
        assert!(!cfg.ignore[1].is_expired_at(on_expiry_day));
        assert!(cfg.ignore[1].is_expired_at(next_day));
    }

    #[test]
    fn parse_audit_config_rejects_unknown_fields_and_invalid_dates_and_ranges() {
        let unknown = json!({ "ignore": [], "unknownField": true });
        assert!(parse_audit_config(Some(&unknown)).is_err());

        let unknown_rule_field = json!({
            "ignore": [{ "id": "GHSA-1111-2222-3333", "typo": 1 }]
        });
        assert!(parse_audit_config(Some(&unknown_rule_field)).is_err());

        let naive_datetime = json!({
            "ignore": [{ "id": "GHSA-1111-2222-3333", "expires": "2027-03-01T12:00:00" }]
        });
        assert!(parse_audit_config(Some(&naive_datetime)).is_err());

        let impossible_date = json!({
            "ignore": [{ "id": "GHSA-1111-2222-3333", "expires": "2027-02-30" }]
        });
        assert!(parse_audit_config(Some(&impossible_date)).is_err());

        let range_pkg = json!({
            "ignore": [{ "id": "GHSA-1111-2222-3333", "packages": ["minimatch@^3.0.0"] }]
        });
        assert!(parse_audit_config(Some(&range_pkg)).is_err());

        let duplicate = json!({
            "ignore": ["GHSA-1111-2222-3333", "ghsa-1111-2222-3333"]
        });
        assert!(parse_audit_config(Some(&duplicate)).is_err());
    }

    #[test]
    fn parse_audit_config_rejects_nested_array_entry_instead_of_deserializing_positional_struct() {
        let nested_array = json!({
            "ignore": [["GHSA-1111-2222-3333", "GHSA-aaaa-bbbb-cccc"]]
        });
        let err = parse_audit_config(Some(&nested_array))
            .expect_err("nested array must be rejected instead of becoming a global ignore");
        assert!(err.contains("ignore[0]"), "error should name index: {err}");
    }

    #[test]
    fn parse_audit_config_rejects_explicit_empty_packages_array() {
        let empty_packages = json!({
            "ignore": [{ "id": "GHSA-1111-2222-3333", "packages": [] }]
        });
        let err = parse_audit_config(Some(&empty_packages))
            .expect_err("explicit empty packages array must not widen to global ignore");
        assert!(
            err.contains("packages"),
            "error should mention packages: {err}"
        );

        for field in ["packages", "expires", "reason"] {
            let explicit_null = json!({
                "ignore": [{ "id": "GHSA-1111-2222-3333", field: null }]
            });
            let null_err = parse_audit_config(Some(&explicit_null))
                .expect_err("explicit null field must be rejected");
            assert!(
                null_err.contains(field),
                "null error must name `{field}`: {null_err}"
            );
        }
    }

    #[test]
    fn parse_audit_config_rejects_noncanonical_exact_versions_and_punctuation_only_ids() {
        for bad_selector in [
            "minimatch@v3.1.2",
            "minimatch@03.1.2",
            "minimatch@ 3.1.2",
            ".hidden",
        ] {
            let cfg = json!({
                "ignore": [{ "id": "GHSA-1111-2222-3333", "packages": [bad_selector] }]
            });
            assert!(
                parse_audit_config(Some(&cfg)).is_err(),
                "expected selector `{bad_selector}` to be rejected"
            );
        }
        assert!(!is_valid_advisory_id("a---"));
        assert!(!is_valid_advisory_id("x-.."));
    }

    #[test]
    fn parse_audit_config_reports_index_and_field_on_structured_rule_typo() {
        let bad = json!({
            "ignore": [
                "GHSA-1111-2222-3333",
                { "id": "GHSA-aaaa-bbbb-cccc", "reasn": "typo" }
            ]
        });
        let err = parse_audit_config(Some(&bad)).expect_err("typo field must fail");
        assert!(err.contains("ignore[1]"), "error should name index: {err}");
        assert!(
            err.contains("reasn"),
            "error should name unknown field: {err}"
        );
    }

    #[test]
    fn merge_audit_configs_tracks_origins_dedups_identical_and_rejects_conflicting_metadata() {
        let root = parse_audit_config(Some(&json!({
            "ignore": [
                {
                    "id": "GHSA-root-only-1111",
                    "reason": "Root rule",
                    "expires": "2027-06-01"
                },
                {
                    "id": "GHSA-same-rule-2222",
                    "reason": "Shared",
                    "expires": "2027-06-01"
                }
            ]
        })))
        .unwrap();
        let member_ok = parse_audit_config(Some(&json!({
            "ignore": [
                {
                    "id": "GHSA-same-rule-2222",
                    "reason": "Shared",
                    "expires": "2027-06-01"
                },
                {
                    "id": "GHSA-member-only-3333",
                    "reason": "Member rule",
                    "expires": "2027-06-01"
                }
            ]
        })))
        .unwrap();
        let merged = merge_audit_configs(root.clone(), member_ok).expect("identical dup merges");
        assert_eq!(merged.ignore.len(), 3);
        assert_eq!(merged.ignore[0].origin, AuditIgnoreOrigin::WorkspaceRoot);
        assert_eq!(merged.ignore[1].origin, AuditIgnoreOrigin::Local);
        assert_eq!(merged.ignore[2].origin, AuditIgnoreOrigin::Local);

        let member_conflict = parse_audit_config(Some(&json!({
            "ignore": [
                {
                    "id": "GHSA-same-rule-2222",
                    "reason": "Shared",
                    "expires": "2028-01-01"
                }
            ]
        })))
        .unwrap();
        let err = merge_audit_configs(root, member_conflict)
            .expect_err("conflicting expiry between root and member must fail");
        assert!(err.contains("conflicting"), "unexpected error: {err}");
    }
}
