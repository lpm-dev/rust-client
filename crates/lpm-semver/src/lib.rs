//! npm-compatible semver parsing and matching for LPM.
//!
//! Wraps the `node-semver` crate with LPM-specific APIs.
//! This gives us npm-compatible behavior out of the box while allowing
//! us to extend or optimize internals later.
//!
//! # Examples
//!
//! ```
//! use lpm_semver::{Version, VersionReq};
//!
//! let version = Version::parse("1.2.3").unwrap();
//! let range = VersionReq::parse("^1.0.0").unwrap();
//! assert!(range.matches(&version));
//! ```

mod strict_version_req;
mod version;
mod version_req;

pub use strict_version_req::StrictVersionReq;
pub use version::{Version, VersionBump};
pub use version_req::{CompactRange, VersionReq, parse_node_semver_range};

/// Find the highest version from a list that satisfies a range.
///
/// Returns `None` if no version matches.
pub fn max_satisfying<'a>(versions: &[&'a Version], range: &VersionReq) -> Option<&'a Version> {
    versions
        .iter()
        .filter(|v| range.matches(v))
        .max_by(|a, b| a.cmp(b))
        .copied()
}

/// Sort versions in ascending order.
pub fn sort_versions(versions: &mut [Version]) {
    versions.sort();
}

/// Parsed package/version/scope selector for policy exclusions such as
/// `release-age-exclude` and `trust-policy-exclude`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyExclusionSelector<'a> {
    Package(&'a str),
    Version { package: &'a str, version: Version },
    Scope(&'a str),
}

impl std::fmt::Display for PolicyExclusionSelector<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Package(package) => formatter.write_str(package),
            Self::Version { package, version } => write!(formatter, "{package}@{version}"),
            Self::Scope(scope) => write!(formatter, "{scope}/*"),
        }
    }
}

/// Parse and validate a policy exclusion selector (`pkg`, `@scope/pkg`,
/// `pkg@1.2.3`, `@scope/pkg@1.2.3`, or `@scope/*`).
pub fn parse_policy_exclusion_selector(raw: &str) -> Result<PolicyExclusionSelector<'_>, String> {
    if raw.is_empty() {
        return Err("entry is empty".to_string());
    }
    if raw.trim() != raw {
        return Err("entry has surrounding whitespace".to_string());
    }
    if raw.chars().any(char::is_whitespace) {
        return Err("entry contains whitespace".to_string());
    }
    if raw == "<root>" {
        return Err("the resolver root cannot be excluded".to_string());
    }
    if raw.contains(':') {
        return Err("protocol and package specifier forms are not supported".to_string());
    }
    if let Some(scope) = raw.strip_suffix("/*") {
        if valid_exclusion_scope(scope) {
            return Ok(PolicyExclusionSelector::Scope(scope));
        }
        return Err("scoped wildcards must use the form `@scope/*`".to_string());
    }
    if raw
        .chars()
        .any(|character| matches!(character, '*' | '?' | '[' | ']'))
    {
        return Err("only the scoped wildcard form `@scope/*` is supported".to_string());
    }

    let version_separator = if raw.starts_with('@') {
        raw.find('/')
            .and_then(|slash| raw[slash + 1..].rfind('@').map(|at| slash + 1 + at))
    } else {
        raw.rfind('@')
    };
    if let Some(separator) = version_separator {
        let package = &raw[..separator];
        let version = &raw[separator + 1..];
        if !valid_exclusion_package_name(package) {
            return Err("entry has an invalid package name".to_string());
        }
        let version = Version::parse(version)
            .map_err(|_| "version exclusions must use an exact semantic version".to_string())?;
        return Ok(PolicyExclusionSelector::Version { package, version });
    }
    if !valid_exclusion_package_name(raw) {
        return Err("entry has an invalid package name".to_string());
    }
    Ok(PolicyExclusionSelector::Package(raw))
}

fn valid_exclusion_scope(scope: &str) -> bool {
    scope.starts_with('@')
        && scope.len() > 1
        && !scope[1..].contains(['/', '\\'])
        && !scope.contains("..")
        && scope.len() <= 214
}

fn valid_exclusion_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 || name.contains('\0') || name.contains("..") {
        return false;
    }
    if name.starts_with('@') {
        let Some(slash_pos) = name.find('/') else {
            return false;
        };
        let scope = &name[..slash_pos];
        let package = &name[slash_pos + 1..];
        return valid_exclusion_scope(scope)
            && !package.is_empty()
            && !package.contains('/')
            && !package.contains('\\');
    }
    !name.contains(['/', '\\', '@'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_satisfying_finds_highest_match() {
        let v1 = Version::parse("1.0.0").unwrap();
        let v2 = Version::parse("1.5.0").unwrap();
        let v3 = Version::parse("2.0.0").unwrap();
        let range = VersionReq::parse("^1.0.0").unwrap();

        let result = max_satisfying(&[&v1, &v2, &v3], &range);
        assert_eq!(result, Some(&v2));
    }

    #[test]
    fn max_satisfying_returns_none_when_no_match() {
        let v1 = Version::parse("2.0.0").unwrap();
        let range = VersionReq::parse("^1.0.0").unwrap();

        assert_eq!(max_satisfying(&[&v1], &range), None);
    }

    #[test]
    fn sort_versions_ascending() {
        let mut versions = vec![
            Version::parse("2.0.0").unwrap(),
            Version::parse("1.0.0").unwrap(),
            Version::parse("1.5.0").unwrap(),
        ];
        sort_versions(&mut versions);
        assert_eq!(versions[0].to_string(), "1.0.0");
        assert_eq!(versions[1].to_string(), "1.5.0");
        assert_eq!(versions[2].to_string(), "2.0.0");
    }

    #[test]
    fn parse_policy_exclusion_selector_accepts_package_version_and_scope_forms() {
        assert_eq!(
            parse_policy_exclusion_selector("lodash").unwrap(),
            PolicyExclusionSelector::Package("lodash")
        );
        assert_eq!(
            parse_policy_exclusion_selector("@acme/pkg").unwrap(),
            PolicyExclusionSelector::Package("@acme/pkg")
        );
        assert_eq!(
            parse_policy_exclusion_selector("@acme/*").unwrap(),
            PolicyExclusionSelector::Scope("@acme")
        );
        assert_eq!(
            parse_policy_exclusion_selector("lodash@4.17.21")
                .unwrap()
                .to_string(),
            "lodash@4.17.21"
        );
        assert_eq!(
            parse_policy_exclusion_selector("@acme/pkg@1.2.3-beta.1")
                .unwrap()
                .to_string(),
            "@acme/pkg@1.2.3-beta.1"
        );
        assert_eq!(
            parse_policy_exclusion_selector("@acme/*")
                .unwrap()
                .to_string(),
            "@acme/*"
        );
    }

    #[test]
    fn parse_policy_exclusion_selector_rejects_invalid_and_unsupported_forms() {
        for invalid in [
            "",
            " lodash",
            "lodash ",
            "a b",
            "<root>",
            "npm:lodash",
            "*",
            "lodash*",
            "@acme/pkg*",
            "@/*",
            "acme/*",
            "@acme",
            "@acme/",
            "lodash@^1.0.0",
            "a/../b",
        ] {
            assert!(
                parse_policy_exclusion_selector(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }
}
