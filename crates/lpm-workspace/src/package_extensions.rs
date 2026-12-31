use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::protocols::{
    CatalogProtocolError, CatalogProtocolResolution, resolve_catalog_reference,
};

/// Per-peer metadata declared inside a `packageExtensions` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageExtensionPeerMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
}

/// Additive dependency and peer-metadata extensions for a matched package selector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageExtensionSpec {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub optional_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_dependencies: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_dependencies_meta: BTreeMap<String, PackageExtensionPeerMeta>,
    // pnpm's and top-level `packageExtensions` are additive-only: already-declared
    // manifest keys win instead of aborting resolution. Tracked per dependency/peer
    // key so overlaying a strict `lpm.packageExtensions` key onto a lenient rule for
    // the same selector preserves each key's own policy.
    #[serde(skip)]
    pub keep_existing_on_conflict: bool,
    #[serde(skip)]
    pub lenient_dependencies: BTreeSet<String>,
    #[serde(skip)]
    pub lenient_peer_dependencies: BTreeSet<String>,
}

impl PackageExtensionSpec {
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_empty()
            && self.optional_dependencies.is_empty()
            && self.peer_dependencies.is_empty()
            && self.peer_dependencies_meta.is_empty()
    }

    pub fn same_rules(&self, other: &Self) -> bool {
        self.dependencies == other.dependencies
            && self.optional_dependencies == other.optional_dependencies
            && self.peer_dependencies == other.peer_dependencies
            && self.peer_dependencies_meta == other.peer_dependencies_meta
    }

    pub fn dep_keeps_existing_on_conflict(&self, dep_name: &str) -> bool {
        self.keep_existing_on_conflict || self.lenient_dependencies.contains(dep_name)
    }

    pub fn peer_keeps_existing_on_conflict(&self, peer_name: &str) -> bool {
        self.keep_existing_on_conflict || self.lenient_peer_dependencies.contains(peer_name)
    }
}

/// Parsed `package.json > lpm.packageExtensions` or `pnpm-workspace.yaml > packageExtensions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageExtensionsConfig {
    pub entries: BTreeMap<String, PackageExtensionSpec>,
}

impl PackageExtensionsConfig {
    pub fn is_empty(&self) -> bool {
        self.entries.values().all(PackageExtensionSpec::is_empty)
    }

    pub fn with_keep_existing_on_conflict(mut self) -> Self {
        for spec in self.entries.values_mut() {
            spec.keep_existing_on_conflict = true;
            spec.lenient_dependencies = spec
                .dependencies
                .keys()
                .chain(spec.optional_dependencies.keys())
                .cloned()
                .collect();
            spec.lenient_peer_dependencies = spec.peer_dependencies.keys().cloned().collect();
        }
        self
    }
}

/// Split a `packageExtensions` selector key (`"pkg"`, `"@scope/pkg"`,
/// `"pkg@^1.0.0"`, `"@scope/pkg@1.x"`) into `(package_name, optional_range)`.
pub fn parse_package_extension_selector(raw: &str) -> Result<(&str, Option<&str>), String> {
    if raw.is_empty() {
        return Err("selector is empty".to_owned());
    }
    if raw.trim() != raw {
        return Err(format!("selector `{raw}` has surrounding whitespace"));
    }
    if raw.contains('\0') {
        return Err(format!("selector `{raw}` contains a NUL byte"));
    }
    if raw == "<root>" {
        return Err("the root package cannot be targeted by `packageExtensions`".to_owned());
    }

    let (name, range) = if let Some(rest) = raw.strip_prefix('@') {
        let Some(slash) = rest.find('/') else {
            return Err(format!(
                "selector `{raw}` has an invalid scoped package name"
            ));
        };
        let after_slash = &raw[1 + slash + 1..];
        if let Some(at_offset) = after_slash.find('@') {
            let split = 1 + slash + 1 + at_offset;
            (&raw[..split], Some(&raw[split + 1..]))
        } else {
            (raw, None)
        }
    } else if let Some(at_pos) = raw.find('@') {
        (&raw[..at_pos], Some(&raw[at_pos + 1..]))
    } else {
        (raw, None)
    };

    if name.contains('>') {
        return Err(format!(
            "selector `{raw}` uses path syntax (`>`); `packageExtensions` keys must be `<package>` or `<package>@<range>`"
        ));
    }
    if !is_valid_package_name(name) {
        return Err(format!(
            "selector `{raw}` has an invalid package name `{name}`"
        ));
    }

    if let Some(range) = range {
        if range.is_empty() || range.trim().is_empty() {
            return Err(format!(
                "selector `{raw}` has an empty version range after `@`"
            ));
        }
        if range.trim() != range {
            return Err(format!(
                "selector `{raw}` has surrounding whitespace in version range `{range}`"
            ));
        }
    }

    Ok((name, range))
}

/// Strictly parse `package.json > lpm.packageExtensions` or `pnpm-workspace.yaml > packageExtensions`.
pub fn parse_package_extensions(
    value: Option<&serde_json::Value>,
) -> Result<PackageExtensionsConfig, String> {
    let Some(value) = value else {
        return Ok(PackageExtensionsConfig::default());
    };
    let Some(map) = value.as_object() else {
        return Err(
            "invalid `packageExtensions`: expected a JSON object mapping package selectors to extension specs"
                .to_owned(),
        );
    };

    let mut entries = BTreeMap::new();
    for (selector, entry_value) in map {
        parse_package_extension_selector(selector)
            .map_err(|err| format!("invalid `packageExtensions` key `{selector}`: {err}"))?;
        let Some(entry_obj) = entry_value.as_object() else {
            return Err(format!(
                "invalid `packageExtensions[\"{selector}\"]`: expected an object with `dependencies`, `optionalDependencies`, `peerDependencies`, or `peerDependenciesMeta`"
            ));
        };

        for field in [
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
            "peerDependenciesMeta",
        ] {
            if entry_obj.get(field).is_some_and(serde_json::Value::is_null) {
                return Err(format!(
                    "invalid `packageExtensions[\"{selector}\"].{field}`: null is not allowed; omit `{field}` instead"
                ));
            }
        }
        if let Some(meta_obj) = entry_obj
            .get("peerDependenciesMeta")
            .and_then(serde_json::Value::as_object)
        {
            for (peer_name, peer_meta) in meta_obj {
                let Some(peer_meta_obj) = peer_meta.as_object() else {
                    return Err(format!(
                        "invalid `packageExtensions[\"{selector}\"].peerDependenciesMeta[\"{peer_name}\"]`: expected an object"
                    ));
                };
                if peer_meta_obj
                    .get("optional")
                    .is_some_and(serde_json::Value::is_null)
                {
                    return Err(format!(
                        "invalid `packageExtensions[\"{selector}\"].peerDependenciesMeta[\"{peer_name}\"].optional`: null is not allowed; use a boolean"
                    ));
                }
            }
        }

        let spec = PackageExtensionSpec::deserialize(entry_value)
            .map_err(|err| format!("invalid `packageExtensions[\"{selector}\"]`: {err}"))?;

        validate_dep_map(selector, "dependencies", &spec.dependencies)?;
        validate_dep_map(
            selector,
            "optionalDependencies",
            &spec.optional_dependencies,
        )?;
        validate_dep_map(selector, "peerDependencies", &spec.peer_dependencies)?;

        for dep_name in spec.dependencies.keys() {
            if spec.optional_dependencies.contains_key(dep_name) {
                return Err(format!(
                    "invalid `packageExtensions[\"{selector}\"]`: `{dep_name}` cannot appear in both `dependencies` and `optionalDependencies`"
                ));
            }
        }

        for peer_name in spec.peer_dependencies_meta.keys() {
            validate_dep_name(selector, "peerDependenciesMeta", peer_name)?;
        }

        entries.insert(selector.clone(), spec);
    }

    Ok(PackageExtensionsConfig { entries })
}

/// Merge two parsed `packageExtensions` maps with per-selector field-level overlay precedence.
pub fn merge_package_extensions(
    base: &PackageExtensionsConfig,
    overlay: &PackageExtensionsConfig,
) -> PackageExtensionsConfig {
    let mut entries = base.entries.clone();
    for (selector, spec) in &overlay.entries {
        match entries.get_mut(selector) {
            Some(existing) => {
                if existing.keep_existing_on_conflict {
                    existing.lenient_dependencies.extend(
                        existing
                            .dependencies
                            .keys()
                            .chain(existing.optional_dependencies.keys())
                            .cloned(),
                    );
                    existing
                        .lenient_peer_dependencies
                        .extend(existing.peer_dependencies.keys().cloned());
                    existing.keep_existing_on_conflict = false;
                }
                for (dep, range) in &spec.dependencies {
                    existing.optional_dependencies.remove(dep);
                    existing.dependencies.insert(dep.clone(), range.clone());
                    if spec.dep_keeps_existing_on_conflict(dep) {
                        existing.lenient_dependencies.insert(dep.clone());
                    } else {
                        existing.lenient_dependencies.remove(dep);
                    }
                }
                for (dep, range) in &spec.optional_dependencies {
                    existing.dependencies.remove(dep);
                    existing
                        .optional_dependencies
                        .insert(dep.clone(), range.clone());
                    if spec.dep_keeps_existing_on_conflict(dep) {
                        existing.lenient_dependencies.insert(dep.clone());
                    } else {
                        existing.lenient_dependencies.remove(dep);
                    }
                }
                for (peer, range) in &spec.peer_dependencies {
                    existing
                        .peer_dependencies
                        .insert(peer.clone(), range.clone());
                    if spec.peer_keeps_existing_on_conflict(peer) {
                        existing.lenient_peer_dependencies.insert(peer.clone());
                    } else {
                        existing.lenient_peer_dependencies.remove(peer);
                    }
                }
                for (peer, meta) in &spec.peer_dependencies_meta {
                    existing
                        .peer_dependencies_meta
                        .insert(peer.clone(), meta.clone());
                }
                let all_deps_lenient = existing
                    .dependencies
                    .keys()
                    .chain(existing.optional_dependencies.keys())
                    .all(|dep| existing.lenient_dependencies.contains(dep));
                let all_peers_lenient = existing
                    .peer_dependencies
                    .keys()
                    .all(|peer| existing.lenient_peer_dependencies.contains(peer));
                existing.keep_existing_on_conflict = all_deps_lenient
                    && all_peers_lenient
                    && (!existing.lenient_dependencies.is_empty()
                        || !existing.lenient_peer_dependencies.is_empty());
            }
            None => {
                entries.insert(selector.clone(), spec.clone());
            }
        }
    }
    PackageExtensionsConfig { entries }
}

/// Resolve any `catalog:` / `catalog:<name>` references inside `packageExtensions`.
pub fn resolve_package_extensions_catalogs(
    config: &PackageExtensionsConfig,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<(PackageExtensionsConfig, Vec<CatalogProtocolResolution>), CatalogProtocolError> {
    let mut resolved_entries = BTreeMap::new();
    let mut resolutions = Vec::new();

    for (selector, spec) in &config.entries {
        let mut next = PackageExtensionSpec {
            dependencies: BTreeMap::new(),
            optional_dependencies: BTreeMap::new(),
            peer_dependencies: BTreeMap::new(),
            peer_dependencies_meta: spec.peer_dependencies_meta.clone(),
            keep_existing_on_conflict: spec.keep_existing_on_conflict,
            lenient_dependencies: spec.lenient_dependencies.clone(),
            lenient_peer_dependencies: spec.lenient_peer_dependencies.clone(),
        };

        for (dep_name, range) in &spec.dependencies {
            if let Some(resolved_spec) = resolve_catalog_reference(dep_name, range, catalogs)? {
                let catalog_name = range
                    .strip_prefix("catalog:")
                    .filter(|name| !name.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                next.dependencies
                    .insert(dep_name.clone(), resolved_spec.to_owned());
                resolutions.push(CatalogProtocolResolution {
                    catalog_name,
                    package_name: dep_name.clone(),
                    reference: range.clone(),
                    specifier: resolved_spec.to_owned(),
                });
            } else {
                next.dependencies.insert(dep_name.clone(), range.clone());
            }
        }
        for (dep_name, range) in &spec.optional_dependencies {
            if let Some(resolved_spec) = resolve_catalog_reference(dep_name, range, catalogs)? {
                let catalog_name = range
                    .strip_prefix("catalog:")
                    .filter(|name| !name.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                next.optional_dependencies
                    .insert(dep_name.clone(), resolved_spec.to_owned());
                resolutions.push(CatalogProtocolResolution {
                    catalog_name,
                    package_name: dep_name.clone(),
                    reference: range.clone(),
                    specifier: resolved_spec.to_owned(),
                });
            } else {
                next.optional_dependencies
                    .insert(dep_name.clone(), range.clone());
            }
        }
        for (peer_name, range) in &spec.peer_dependencies {
            if let Some(resolved_spec) = resolve_catalog_reference(peer_name, range, catalogs)? {
                let catalog_name = range
                    .strip_prefix("catalog:")
                    .filter(|name| !name.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                next.peer_dependencies
                    .insert(peer_name.clone(), resolved_spec.to_owned());
                resolutions.push(CatalogProtocolResolution {
                    catalog_name,
                    package_name: peer_name.clone(),
                    reference: range.clone(),
                    specifier: resolved_spec.to_owned(),
                });
            } else {
                next.peer_dependencies
                    .insert(peer_name.clone(), range.clone());
            }
        }

        resolved_entries.insert(selector.clone(), next);
    }

    Ok((
        PackageExtensionsConfig {
            entries: resolved_entries,
        },
        resolutions,
    ))
}

fn validate_dep_map(
    selector: &str,
    field: &str,
    map: &BTreeMap<String, String>,
) -> Result<(), String> {
    for (dep_name, range) in map {
        validate_dep_name(selector, field, dep_name)?;
        if range.is_empty() || range.trim().is_empty() {
            return Err(format!(
                "invalid `packageExtensions[\"{selector}\"].{field}[\"{dep_name}\"]`: version range must not be empty"
            ));
        }
        if range.trim() != range {
            return Err(format!(
                "invalid `packageExtensions[\"{selector}\"].{field}[\"{dep_name}\"]`: version range has surrounding whitespace"
            ));
        }
    }
    Ok(())
}

fn validate_dep_name(selector: &str, field: &str, name: &str) -> Result<(), String> {
    if !is_valid_package_name(name) {
        return Err(format!(
            "invalid `packageExtensions[\"{selector}\"].{field}`: invalid package name `{name}`"
        ));
    }
    Ok(())
}

fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 256
        || name.trim() != name
        || name.chars().any(char::is_whitespace)
        || name.contains('\0')
        || name.contains("..")
        || name.contains('\\')
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !scope.contains(['/', '@'])
            && !pkg.contains(['/', '@'])
    } else {
        !name.contains(['/', '@'])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_package_extension_selector_splits_unscoped_and_scoped_forms() {
        assert_eq!(parse_package_extension_selector("foo"), Ok(("foo", None)));
        assert_eq!(
            parse_package_extension_selector("foo@^1.2.3"),
            Ok(("foo", Some("^1.2.3")))
        );
        assert_eq!(
            parse_package_extension_selector("@scope/foo"),
            Ok(("@scope/foo", None))
        );
        assert_eq!(
            parse_package_extension_selector("@scope/foo@>=1.0.0 <2.0.0"),
            Ok(("@scope/foo", Some(">=1.0.0 <2.0.0")))
        );
    }

    #[test]
    fn parse_package_extension_selector_rejects_empty_ranges_paths_and_invalid_names() {
        assert!(parse_package_extension_selector("").is_err());
        assert!(parse_package_extension_selector("foo@").is_err());
        assert!(parse_package_extension_selector("@scope/foo@").is_err());
        assert!(parse_package_extension_selector("a>b").is_err());
        assert!(parse_package_extension_selector(" foo ").is_err());
        assert!(parse_package_extension_selector("@scope").is_err());
    }

    #[test]
    fn parse_package_extensions_accepts_all_supported_fields() {
        let value = json!({
            "react-redux@^8.0.0": {
                "dependencies": {
                    "hoist-non-react-statics": "^3.3.2"
                },
                "optionalDependencies": {
                    "fsevents": "^2.3.3"
                },
                "peerDependencies": {
                    "react-dom": ">=18"
                },
                "peerDependenciesMeta": {
                    "react-dom": {
                        "optional": true
                    }
                }
            }
        });
        let parsed = parse_package_extensions(Some(&value)).expect("valid packageExtensions");
        let spec = parsed
            .entries
            .get("react-redux@^8.0.0")
            .expect("entry present");
        assert_eq!(
            spec.dependencies
                .get("hoist-non-react-statics")
                .map(String::as_str),
            Some("^3.3.2")
        );
        assert_eq!(
            spec.optional_dependencies
                .get("fsevents")
                .map(String::as_str),
            Some("^2.3.3")
        );
        assert_eq!(
            spec.peer_dependencies.get("react-dom").map(String::as_str),
            Some(">=18")
        );
        assert_eq!(
            spec.peer_dependencies_meta
                .get("react-dom")
                .and_then(|meta| meta.optional),
            Some(true)
        );
    }

    #[test]
    fn parse_package_extensions_rejects_unknown_fields_nulls_and_duplicate_optionality() {
        assert!(parse_package_extensions(Some(&json!([]))).is_err());
        assert!(parse_package_extensions(Some(&json!(null))).is_err());
        assert!(
            parse_package_extensions(Some(&json!({
                "foo": { "devDependencies": { "bar": "^1.0.0" } }
            })))
            .is_err()
        );
        assert!(
            parse_package_extensions(Some(&json!({
                "foo": { "dependencies": null }
            })))
            .is_err()
        );
        assert!(
            parse_package_extensions(Some(&json!({
                "foo": {
                    "dependencies": { "bar": "^1.0.0" },
                    "optionalDependencies": { "bar": "^1.0.0" }
                }
            })))
            .is_err()
        );
        assert!(
            parse_package_extensions(Some(&json!({
                "foo": {
                    "peerDependenciesMeta": { "bar": { "optional": null } }
                }
            })))
            .is_err()
        );
    }

    #[test]
    fn resolve_package_extensions_catalogs_expands_default_and_named_catalogs() {
        let config = parse_package_extensions(Some(&json!({
            "foo": {
                "dependencies": { "bar": "catalog:" },
                "peerDependencies": { "react": "catalog:react18" }
            }
        })))
        .unwrap();
        let mut catalogs = HashMap::new();
        catalogs.insert(
            "default".to_owned(),
            HashMap::from([("bar".to_owned(), "^2.1.0".to_owned())]),
        );
        catalogs.insert(
            "react18".to_owned(),
            HashMap::from([("react".to_owned(), "^18.2.0".to_owned())]),
        );
        let (resolved, refs) = resolve_package_extensions_catalogs(&config, &catalogs).unwrap();
        let spec = resolved.entries.get("foo").unwrap();
        assert_eq!(
            spec.dependencies.get("bar").map(String::as_str),
            Some("^2.1.0")
        );
        assert_eq!(
            spec.peer_dependencies.get("react").map(String::as_str),
            Some("^18.2.0")
        );
        assert_eq!(refs.len(), 2);
    }

    #[test]
    fn merge_package_extensions_preserves_per_key_conflict_policy() {
        let base = parse_package_extensions(Some(&json!({
            "foo": {
                "dependencies": { "a": "^1.0.0", "c": "^1.0.0" },
                "peerDependencies": { "react": "^18.0.0" }
            }
        })))
        .unwrap()
        .with_keep_existing_on_conflict();
        let overlay = parse_package_extensions(Some(&json!({
            "foo": {
                "dependencies": { "b": "^2.0.0", "c": "^3.0.0" }
            }
        })))
        .unwrap();

        let merged = merge_package_extensions(&base, &overlay);
        let spec = merged.entries.get("foo").unwrap();
        assert!(!spec.keep_existing_on_conflict);
        assert!(spec.dep_keeps_existing_on_conflict("a"));
        assert!(!spec.dep_keeps_existing_on_conflict("b"));
        assert!(!spec.dep_keeps_existing_on_conflict("c"));
        assert!(spec.peer_keeps_existing_on_conflict("react"));
    }
}
