use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::discovery::Workspace;

/// Returns the relative path portion of a `workspace:<relative-path>` specifier
/// (e.g. `workspace:./pkg/dist`, `workspace:../core`, `workspace:.`, `workspace:..`).
pub fn workspace_relative_path(raw_specifier: &str) -> Option<&str> {
    let protocol = raw_specifier.strip_prefix("workspace:")?;
    if matches!(protocol, "." | "..") || protocol.starts_with("./") || protocol.starts_with("../") {
        Some(protocol)
    } else {
        None
    }
}

/// Returns `true` when `member_version` is valid semver and satisfies `range`,
/// matching the workspace installer's npm range and prerelease wildcard rules.
pub fn version_satisfies_range(member_version: &str, range: &str) -> bool {
    let trimmed = range.trim();
    let Ok(ver) = lpm_semver::Version::parse(member_version.trim()) else {
        return false;
    };
    if trimmed.is_empty() || trimmed == "*" || trimmed == "latest" {
        return true;
    }
    let Ok(parsed) = lpm_semver::CompactRange::parse(trimmed) else {
        return false;
    };
    parsed.matches(&ver) || (parsed.is_any() && ver.is_prerelease())
}

/// Parse a non-path `workspace:` specifier into `(target_package_name, version_part)`.
///
/// Supports both standard `workspace:*` / `workspace:^` / `workspace:~` /
/// `workspace:^1.0.0` (where target is `dep_key`) and pnpm workspace aliases
/// such as `workspace:@scope/name@^` or `workspace:other@*` (where target is
/// the explicit package name before the last `@`). Returns `None` for
/// non-`workspace:` specifiers or `workspace:<relative-path>` specifiers.
pub fn parse_workspace_protocol<'a>(
    dep_key: &'a str,
    raw_specifier: &'a str,
) -> Option<(&'a str, &'a str)> {
    let protocol = raw_specifier.strip_prefix("workspace:")?;
    if workspace_relative_path(raw_specifier).is_some() {
        return None;
    }
    if let Some(rest) = protocol.strip_prefix('@') {
        if let Some((scope_and_name, version_part)) = rest.rsplit_once('@')
            && let Some((scope, pkg)) = scope_and_name.split_once('/')
            && !scope.is_empty()
            && !pkg.is_empty()
            && !pkg.contains('/')
            && !version_part.is_empty()
            && is_valid_workspace_alias_segment(scope)
            && is_valid_workspace_alias_segment(pkg)
        {
            let target = &protocol[..1 + scope_and_name.len()];
            return Some((target, version_part));
        }
        return Some((dep_key, protocol));
    }
    if let Some((pkg, version_part)) = protocol.rsplit_once('@')
        && !pkg.is_empty()
        && !pkg.contains('/')
        && !version_part.is_empty()
        && is_valid_workspace_alias_segment(pkg)
    {
        return Some((pkg, version_part));
    }
    Some((dep_key, protocol))
}

fn is_valid_workspace_alias_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.starts_with('.')
        && !segment.starts_with('_')
        && !segment.contains("..")
        && !segment.contains(['\\', ':', '?', '#', '%', '@'])
        && !segment
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

pub fn validate_workspace_protocol_version(
    package_name: &str,
    raw_specifier: &str,
    member_version: &str,
) -> Result<(), String> {
    let Some((target_name, protocol)) = parse_workspace_protocol(package_name, raw_specifier)
    else {
        return Err(format!(
            "dependency {package_name:?} has non-workspace specifier {raw_specifier:?}"
        ));
    };
    if matches!(protocol, "" | "*" | "^" | "~") {
        return Ok(());
    }
    let requirement = lpm_semver::VersionReq::parse(protocol).map_err(|error| {
        format!(
            "{raw_specifier} for package {target_name:?} has invalid workspace version range {protocol:?}: {error}"
        )
    })?;
    let version = lpm_semver::Version::parse(member_version).map_err(|error| {
        format!("workspace package {target_name:?} has invalid version {member_version:?}: {error}")
    })?;
    if requirement.matches(&version) {
        return Ok(());
    }
    Err(format!(
        "{raw_specifier} requires package {target_name:?} to match {protocol:?}, but the workspace member version is {member_version}"
    ))
}

pub fn resolve_workspace_protocol(
    deps: &mut HashMap<String, String>,
    workspace: &Workspace,
) -> Result<Vec<(String, String, String)>, String> {
    let mut resolved = Vec::new();

    // Build member name -> version mapping. Non-root workspace members take
    // precedence over a same-named workspace root, while duplicate names among
    // non-root members remain ambiguous.
    let mut member_versions: HashMap<&str, &str> = HashMap::new();
    let mut duplicate_names: HashSet<&str> = HashSet::new();
    for member in &workspace.members {
        let Some(name) = member.package.name.as_deref() else {
            continue;
        };
        let version = member.package.workspace_version();
        if member_versions.insert(name, version).is_some() {
            duplicate_names.insert(name);
        }
    }
    if let Some(root_name) = workspace.root_package.name.as_deref()
        && !member_versions.contains_key(root_name)
    {
        let root_version = workspace.root_package.workspace_version();
        member_versions.insert(root_name, root_version);
    }

    for (name, range) in deps.iter_mut() {
        let Some((target_name, protocol)) = parse_workspace_protocol(name, range) else {
            continue;
        };
        let target_name = target_name.to_string();
        let protocol = protocol.to_string();

        if duplicate_names.contains(target_name.as_str()) {
            let mut paths: Vec<String> = workspace
                .members
                .iter()
                .filter(|m| m.package.name.as_deref() == Some(target_name.as_str()))
                .map(|m| m.path.display().to_string())
                .collect();
            paths.sort_unstable();
            return Err(format!(
                "{range} references ambiguous package '{target_name}' declared by multiple workspace members: {}",
                paths.join(", ")
            ));
        }

        if let Some(&member_version) = member_versions.get(target_name.as_str()) {
            let original = range.clone();
            validate_workspace_protocol_version(&target_name, &original, member_version)?;
            let rewritten = match protocol.as_str() {
                "*" | "" => member_version.to_string(),
                "^" => format!("^{member_version}"),
                "~" => format!("~{member_version}"),
                // workspace:>=1.0.0 → passthrough as-is
                exact => exact.to_string(),
            };
            *range = if target_name != *name {
                format!("npm:{target_name}@{rewritten}")
            } else {
                rewritten
            };
            resolved.push((name.clone(), original, range.clone()));
        } else {
            let mut available: Vec<&str> = member_versions.keys().copied().collect();
            available.sort();
            let available_str = if available.is_empty() {
                "(none)".to_string()
            } else {
                available.join(", ")
            };
            return Err(format!(
                "{range} references package '{target_name}' which is not a workspace member. \
				 Available members: {available_str}"
            ));
        }
    }

    Ok(resolved)
}

/// One dependency rewritten from a catalog protocol reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogProtocolResolution {
    /// Catalog name used for lookup. Bare `catalog:` resolves through `default`.
    pub catalog_name: String,
    /// Dependency package name from the consumer manifest.
    pub package_name: String,
    /// Consumer-side protocol reference, e.g. `catalog:` or `catalog:testing`.
    pub reference: String,
    /// Range/specifier stored in the catalog entry.
    pub specifier: String,
}

/// Error raised while resolving a dependency's catalog protocol reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogProtocolError {
    CatalogNotFound {
        dependency: String,
        catalog: String,
        available: String,
    },
    EntryNotFound {
        dependency: String,
        catalog: String,
        available: String,
    },
    RecursiveDefinition {
        dependency: String,
        catalog: String,
        specifier: String,
    },
}

impl fmt::Display for CatalogProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogProtocolError::CatalogNotFound {
                dependency,
                catalog,
                available,
            } => write!(
                f,
                "catalog '{catalog}' not found for dependency '{dependency}'. Available catalogs: {available}"
            ),
            CatalogProtocolError::EntryNotFound {
                dependency,
                catalog,
                available,
            } => write!(
                f,
                "dependency '{dependency}' not found in catalog '{catalog}'. Available: {available}"
            ),
            CatalogProtocolError::RecursiveDefinition {
                dependency,
                catalog,
                specifier,
            } => write!(
                f,
                "invalid recursive catalog entry for dependency '{dependency}' in catalog '{catalog}': catalog entry value '{specifier}' cannot use the catalog protocol recursively"
            ),
        }
    }
}

impl std::error::Error for CatalogProtocolError {}

/// Resolve `catalog:` and `catalog:{name}` protocol references in dependencies.
///
/// - `"catalog:"` resolves from `catalogs["default"]`
/// - `"catalog:testing"` resolves from `catalogs["testing"]`
///
/// Must be called before passing dependencies to the resolver.
///
/// Returns a list of catalog resolution records for logging and lockfile provenance.
pub fn resolve_catalog_protocol(
    deps: &mut HashMap<String, String>,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<Vec<CatalogProtocolResolution>, CatalogProtocolError> {
    let mut resolved = Vec::new();

    for (name, range) in deps.iter_mut() {
        let Some(catalog_ref) = range.strip_prefix("catalog:") else {
            continue;
        };
        let catalog_name = catalog_name(catalog_ref).to_string();
        let version = catalog_entry(name, &catalog_name, catalogs)?;
        let original = std::mem::replace(range, version.clone());
        resolved.push(CatalogProtocolResolution {
            catalog_name,
            package_name: name.clone(),
            reference: original,
            specifier: version.clone(),
        });
    }

    Ok(resolved)
}

/// The specifier `reference`, a `catalog:` or `catalog:{name}` reference for
/// `dependency`, stands for, or `None` when `reference` is no catalog
/// reference. Resolves exactly as [`resolve_catalog_protocol`] does.
pub fn resolve_catalog_reference<'a>(
    dependency: &str,
    reference: &str,
    catalogs: &'a HashMap<String, HashMap<String, String>>,
) -> Result<Option<&'a str>, CatalogProtocolError> {
    let Some(catalog_ref) = reference.strip_prefix("catalog:") else {
        return Ok(None);
    };
    catalog_entry(dependency, catalog_name(catalog_ref), catalogs).map(|entry| Some(entry.as_str()))
}

fn catalog_name(catalog_ref: &str) -> &str {
    if catalog_ref.is_empty() {
        "default"
    } else {
        catalog_ref
    }
}

fn catalog_entry<'a>(
    dependency: &str,
    catalog_name: &str,
    catalogs: &'a HashMap<String, HashMap<String, String>>,
) -> Result<&'a String, CatalogProtocolError> {
    let catalog =
        catalogs
            .get(catalog_name)
            .ok_or_else(|| CatalogProtocolError::CatalogNotFound {
                dependency: dependency.to_string(),
                catalog: catalog_name.to_string(),
                available: format_catalog_keys(catalogs.keys()),
            })?;
    let version = catalog
        .get(dependency)
        .ok_or_else(|| CatalogProtocolError::EntryNotFound {
            dependency: dependency.to_string(),
            catalog: catalog_name.to_string(),
            available: format_catalog_keys(catalog.keys()),
        })?;
    if version.starts_with("catalog:") {
        return Err(CatalogProtocolError::RecursiveDefinition {
            dependency: dependency.to_string(),
            catalog: catalog_name.to_string(),
            specifier: version.clone(),
        });
    }
    Ok(version)
}

fn format_catalog_keys<'a>(keys: impl Iterator<Item = &'a String>) -> String {
    let mut keys: Vec<&str> = keys.map(String::as_str).collect();
    if keys.is_empty() {
        "(none)".to_string()
    } else {
        keys.sort_unstable();
        keys.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::WorkspaceMember;
    use crate::package_json::PackageJson;
    use std::collections::HashMap;

    fn make_workspace(members: Vec<(&str, &str)>) -> Workspace {
        let root = std::path::PathBuf::from("/test");
        let root_package = PackageJson {
            name: Some("root".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };
        let members = members
            .into_iter()
            .map(|(name, version)| WorkspaceMember {
                path: root.join(format!("packages/{name}")),
                package: PackageJson {
                    name: Some(name.to_string()),
                    version: Some(version.to_string()),
                    ..Default::default()
                },
            })
            .collect();
        Workspace {
            root,
            root_package,
            members,
            skipped_member_symlinks: Vec::new(),
        }
    }

    #[test]
    fn workspace_star_resolves_to_exact() {
        let ws = make_workspace(vec![("@scope/ui", "2.3.1")]);
        let mut deps = HashMap::from([("@scope/ui".to_string(), "workspace:*".to_string())]);
        let resolved = resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["@scope/ui"], "2.3.1");
        assert_eq!(resolved.len(), 1);
    }

    #[test]
    fn workspace_caret() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:^".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "^1.0.0");
    }

    #[test]
    fn workspace_tilde() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:~".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "~1.0.0");
    }

    #[test]
    fn workspace_missing_member_errors() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("missing".to_string(), "workspace:*".to_string())]);
        let err = resolve_workspace_protocol(&mut deps, &ws).unwrap_err();
        assert!(
            err.contains("not a workspace member"),
            "expected 'not a workspace member' in error, got: {err}"
        );
        assert!(
            err.contains("utils"),
            "expected available member 'utils' in error, got: {err}"
        );
    }

    #[test]
    fn non_workspace_deps_unchanged() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([
            ("react".to_string(), "^18.2.0".to_string()),
            ("utils".to_string(), "workspace:*".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["react"], "^18.2.0"); // unchanged
        assert_eq!(deps["utils"], "1.0.0"); // resolved
    }

    #[test]
    fn multiple_members() {
        let ws = make_workspace(vec![("@scope/ui", "2.0.0"), ("@scope/utils", "1.5.0")]);
        let mut deps = HashMap::from([
            ("@scope/ui".to_string(), "workspace:^".to_string()),
            ("@scope/utils".to_string(), "workspace:~".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["@scope/ui"], "^2.0.0");
        assert_eq!(deps["@scope/utils"], "~1.5.0");
    }

    #[test]
    fn workspace_empty_protocol_resolves_to_exact() {
        let ws = make_workspace(vec![("utils", "3.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "3.0.0");
    }

    #[test]
    fn workspace_explicit_version() {
        let ws = make_workspace(vec![("utils", "1.2.3")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:1.2.3".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "1.2.3"); // exact passthrough
    }

    /// `workspace:` with arbitrary semver range is a passthrough.
    /// e.g., "workspace:>=1.0.0" for a member with version "2.0.0" → resolves to ">=1.0.0".
    #[test]
    fn workspace_semver_range_passthrough() {
        let ws = make_workspace(vec![("utils", "2.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:>=1.0.0".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        // The range after "workspace:" is kept as-is — the member's actual version is irrelevant
        assert_eq!(deps["utils"], ">=1.0.0");
    }

    #[test]
    fn workspace_explicit_range_rejects_a_nonmatching_member_version() {
        let ws = make_workspace(vec![("utils", "2.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:^1.0.0".to_string())]);

        let error = resolve_workspace_protocol(&mut deps, &ws)
            .expect_err("an explicit workspace range must constrain the local member");

        assert!(error.contains("workspace:^1.0.0"), "{error}");
        assert!(error.contains("2.0.0"), "{error}");
    }

    #[test]
    fn member_without_version_defaults_to_0_0_0() {
        let root = std::path::PathBuf::from("/test");
        let ws = Workspace {
            root: root.clone(),
            root_package: PackageJson {
                name: Some("root".to_string()),
                ..Default::default()
            },
            members: vec![WorkspaceMember {
                path: root.join("packages/no-ver"),
                package: PackageJson {
                    name: Some("no-ver".to_string()),
                    version: None,
                    ..Default::default()
                },
            }],
            skipped_member_symlinks: Vec::new(),
        };
        let mut deps = HashMap::from([("no-ver".to_string(), "workspace:*".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["no-ver"], "0.0.0");
    }

    /// Lockfile assertion: after resolve_workspace_protocol, no values contain
    /// "workspace:" prefix. This guarantees the lockfile (and published tarball)
    /// will contain concrete semver, not protocol references.
    #[test]
    fn no_workspace_protocol_survives_resolution() {
        let ws = make_workspace(vec![
            ("@scope/ui", "2.3.1"),
            ("@scope/core", "1.0.0"),
            ("utils", "3.5.0"),
        ]);
        let mut deps = HashMap::from([
            ("@scope/ui".to_string(), "workspace:*".to_string()),
            ("@scope/core".to_string(), "workspace:^".to_string()),
            ("utils".to_string(), "workspace:~".to_string()),
            ("lodash".to_string(), "^4.17.0".to_string()),
            ("react".to_string(), "^18.0.0".to_string()),
        ]);

        resolve_workspace_protocol(&mut deps, &ws).unwrap();

        for (name, range) in &deps {
            assert!(
                !range.starts_with("workspace:"),
                "{name} still has workspace: protocol after resolution: {range}"
            );
        }

        // Verify concrete values
        assert_eq!(deps["@scope/ui"], "2.3.1");
        assert_eq!(deps["@scope/core"], "^1.0.0");
        assert_eq!(deps["utils"], "~3.5.0");
        // Non-workspace deps unchanged
        assert_eq!(deps["lodash"], "^4.17.0");
        assert_eq!(deps["react"], "^18.0.0");
    }

    #[test]
    fn catalog_default_resolves() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0");
    }

    #[test]
    fn catalog_named_resolves() {
        let mut deps = HashMap::from([("jest".to_string(), "catalog:testing".to_string())]);
        let catalogs = HashMap::from([(
            "testing".to_string(),
            HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["jest"], "^29.0.0");
    }

    #[test]
    fn catalog_missing_catalog_errors() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:nonexistent".to_string())]);
        let catalogs = HashMap::new();
        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("catalog 'nonexistent' not found"));
    }

    #[test]
    fn catalog_missing_entry_errors() {
        let mut deps = HashMap::from([("vue".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
        )]);
        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("dependency 'vue' not found in catalog"));
    }

    #[test]
    fn a_single_catalog_reference_resolves_as_the_dependency_map_does() {
        let catalogs = HashMap::from([
            (
                "default".to_string(),
                HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
            ),
            (
                "testing".to_string(),
                HashMap::from([
                    ("vitest".to_string(), "^3.0.0".to_string()),
                    ("loop".to_string(), "catalog:".to_string()),
                ]),
            ),
        ]);

        assert_eq!(
            resolve_catalog_reference("react", "catalog:", &catalogs).unwrap(),
            Some("^18.2.0")
        );
        assert_eq!(
            resolve_catalog_reference("vitest", "catalog:testing", &catalogs).unwrap(),
            Some("^3.0.0")
        );
        assert_eq!(
            resolve_catalog_reference("react", "^18.0.0", &catalogs).unwrap(),
            None
        );
        for (dependency, reference) in [
            ("vue", "catalog:"),
            ("react", "catalog:missing"),
            ("loop", "catalog:testing"),
        ] {
            let mut deps = HashMap::from([(dependency.to_string(), reference.to_string())]);
            assert_eq!(
                resolve_catalog_reference(dependency, reference, &catalogs)
                    .unwrap_err()
                    .to_string(),
                resolve_catalog_protocol(&mut deps, &catalogs)
                    .unwrap_err()
                    .to_string(),
            );
        }
    }

    #[test]
    fn catalog_recursive_entry_errors_before_resolution() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "catalog:shared".to_string())]),
        )]);

        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        let err = result.expect_err("recursive catalog value must error");
        let message = err.to_string();

        assert!(
            matches!(
                err,
                CatalogProtocolError::RecursiveDefinition {
                    dependency,
                    catalog,
                    specifier,
                } if dependency == "react" && catalog == "default" && specifier == "catalog:shared"
            ),
            "error should preserve typed recursive catalog context, got: {message}"
        );
        assert!(
            message.contains("recursive")
                && message.contains("react")
                && message.contains("catalog 'default'")
                && message.contains("catalog:shared"),
            "error should identify recursive catalog entry, got: {message}"
        );
        assert_eq!(
            deps["react"], "catalog:",
            "failed catalog resolution must leave dependency spec unchanged"
        );
    }

    #[test]
    fn non_catalog_deps_unchanged() {
        let mut deps = HashMap::from([
            ("react".to_string(), "^18.2.0".to_string()),
            ("jest".to_string(), "catalog:testing".to_string()),
        ]);
        let catalogs = HashMap::from([(
            "testing".to_string(),
            HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0"); // unchanged
        assert_eq!(deps["jest"], "^29.0.0"); // resolved
    }

    #[test]
    fn catalog_returns_resolved_log() {
        let mut deps = HashMap::from([
            ("react".to_string(), "catalog:".to_string()),
            ("jest".to_string(), "catalog:testing".to_string()),
        ]);
        let catalogs = HashMap::from([
            (
                "default".to_string(),
                HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
            ),
            (
                "testing".to_string(),
                HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
            ),
        ]);
        let resolved = resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(resolved.len(), 2);
    }

    #[test]
    fn catalog_multiple_entries_in_default() {
        let mut deps = HashMap::from([
            ("react".to_string(), "catalog:".to_string()),
            ("react-dom".to_string(), "catalog:".to_string()),
        ]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([
                ("react".to_string(), "^18.2.0".to_string()),
                ("react-dom".to_string(), "^18.2.0".to_string()),
            ]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0");
        assert_eq!(deps["react-dom"], "^18.2.0");
    }

    #[test]
    fn workspace_alias_protocol_parses_and_resolves_scoped_and_unscoped_targets() {
        assert_eq!(
            parse_workspace_protocol("my-alias", "workspace:@acme/ui@*"),
            Some(("@acme/ui", "*"))
        );
        assert_eq!(
            parse_workspace_protocol("my-alias", "workspace:utils@^1.0.0"),
            Some(("utils", "^1.0.0"))
        );
        assert_eq!(
            parse_workspace_protocol("utils", "workspace:*"),
            Some(("utils", "*"))
        );

        let ws = make_workspace(vec![("@acme/ui", "2.3.0"), ("utils", "1.4.0")]);
        let mut deps = HashMap::from([
            ("ui-alias".to_string(), "workspace:@acme/ui@*".to_string()),
            ("utils-alias".to_string(), "workspace:utils@^".to_string()),
            ("@acme/ui".to_string(), "workspace:@acme/ui@~".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["ui-alias"], "npm:@acme/ui@2.3.0");
        assert_eq!(deps["utils-alias"], "npm:utils@^1.4.0");
        assert_eq!(deps["@acme/ui"], "~2.3.0");
    }

    #[test]
    fn workspace_alias_protocol_rejects_mismatched_explicit_range() {
        let ws = make_workspace(vec![("@acme/ui", "2.0.0")]);
        let mut deps = HashMap::from([(
            "ui-alias".to_string(),
            "workspace:@acme/ui@^1.0.0".to_string(),
        )]);
        let err = resolve_workspace_protocol(&mut deps, &ws)
            .expect_err("mismatched alias range must fail");
        assert!(err.contains("@acme/ui"), "{err}");
        assert!(err.contains("2.0.0"), "{err}");
    }
}
