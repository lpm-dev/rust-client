//! npm `package-lock.json` parser.
//!
//! Supports lockfile versions 1, 2, and 3:
//! - v3 (npm 7+): uses `packages` map with `node_modules/` prefixed keys
//! - v2 (npm 6→7 bridge): has both `packages` and `dependencies` — prefers `packages`
//! - v1 (npm 5–6): uses nested `dependencies` tree
//!
//! Package rows retain their exact installed paths. Dependency edges resolve through
//! the package-specific `node_modules` scopes visible from those paths.

use crate::{
    FetchedFrom, MAX_PACKAGES, MigratedPackage, enforce_package_limit, read_lockfile_snapshot,
};
use lpm_common::LpmError;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use tracing::warn;

/// One decoded npm lockfile snapshot and the exact installed paths that
/// correspond to its normalized registry package rows.
#[derive(Debug)]
pub struct ParsedNpmLockfile {
    pub version: u32,
    pub packages: Vec<MigratedPackage>,
    /// Installed paths (`packages` keys) marked `"devOptional": true` in npm's
    /// lockfile (optional in production and also reachable from dev).
    pub dev_optional_paths: HashSet<String>,
    /// Direct per-importer locked semver versions keyed by importer path then local dependency name.
    pub direct_pins: crate::DirectImporterPins,
}

const MAX_NPM_DEPENDENCIES_PER_PACKAGE: usize = 10_000;
const MAX_NPM_DEPENDENCY_EDGES: usize = 1_000_000;
const MAX_NPM_PACKAGE_PATH_BYTES: usize = 32 * 1024;
const MAX_NPM_PACKAGE_DEPTH: usize = 256;

struct V2PackagesDecoded {
    entries: Vec<RawEntry>,
    url_specs: HashMap<String, HashSet<String>>,
    direct_pins: crate::DirectImporterPins,
}

struct NpmLockfile {
    lockfile_version: Option<Value>,
    packages: Option<V2PackagesDecoded>,
    dependencies: Option<V1Dependencies>,
}

enum V1Dependencies {
    Map(Vec<RawEntry>),
    NonMap,
}

struct NpmLockfileSeed {
    allow_missing_resolved: bool,
}

impl<'de> DeserializeSeed<'de> for NpmLockfileSeed {
    type Value = NpmLockfile;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(NpmLockfileVisitor {
            allow_missing_resolved: self.allow_missing_resolved,
        })
    }
}

struct NpmLockfileVisitor {
    allow_missing_resolved: bool,
}

impl<'de> Visitor<'de> for NpmLockfileVisitor {
    type Value = NpmLockfile;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an npm package-lock object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut lockfile_version = None;
        let mut packages = None;
        let mut dependencies = None;
        let mut saw_dependencies = false;

        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "lockfileVersion" => {
                    if lockfile_version.is_some() {
                        return Err(de::Error::duplicate_field("lockfileVersion"));
                    }
                    lockfile_version = Some(map.next_value::<Value>()?);
                }
                "packages" => {
                    if packages.is_some() {
                        return Err(de::Error::duplicate_field("packages"));
                    }
                    packages = Some(map.next_value_seed(V2PackagesSeed {
                        allow_missing_resolved: self.allow_missing_resolved,
                    })?);
                }
                "dependencies" => {
                    if saw_dependencies {
                        return Err(de::Error::duplicate_field("dependencies"));
                    }
                    saw_dependencies = true;
                    let version_uses_packages = lockfile_version
                        .as_ref()
                        .and_then(Value::as_u64)
                        .is_some_and(|version| version >= 2);
                    if packages.is_some() || version_uses_packages {
                        map.next_value::<IgnoredAny>()?;
                        dependencies = Some(V1Dependencies::NonMap);
                        continue;
                    }
                    let mut state = V1DecodeState {
                        allow_missing_resolved: self.allow_missing_resolved,
                        ..Default::default()
                    };
                    map.next_value_seed(V1DependenciesSeed {
                        state: &mut state,
                        parent_path: String::new(),
                        depth: 0,
                    })?;
                    dependencies = Some(if state.root_was_map {
                        V1Dependencies::Map(state.entries)
                    } else {
                        V1Dependencies::NonMap
                    });
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }

        Ok(NpmLockfile {
            lockfile_version,
            packages,
            dependencies,
        })
    }
}

/// Parse an npm `package-lock.json` file from disk.
pub fn parse(path: &Path, lockfile_version: u32) -> Result<Vec<MigratedPackage>, LpmError> {
    let content = read_lockfile_snapshot(path)?;
    parse_str(&content, lockfile_version)
}

/// Decode an npm lockfile snapshot once for migration.
pub fn parse_snapshot(content: &str) -> Result<ParsedNpmLockfile, LpmError> {
    parse_snapshot_with_options(content, false)
}

/// Decode an npm lockfile snapshot for audit/query inventory, preserving
/// versioned non-link entries even when `resolved` is omitted (e.g., npm's
/// `omit-lockfile-registry-resolved`).
pub fn parse_snapshot_for_inventory(content: &str) -> Result<ParsedNpmLockfile, LpmError> {
    parse_snapshot_with_options(content, true)
}

fn parse_snapshot_with_options(
    content: &str,
    allow_missing_resolved: bool,
) -> Result<ParsedNpmLockfile, LpmError> {
    let lockfile = decode_lockfile(content, allow_missing_resolved)?;
    let version = lockfile_version_from_field(lockfile.lockfile_version.as_ref())?;
    let (packages, dev_optional_paths, direct_pins) =
        parse_lockfile_maps_with_meta(lockfile, version)?;

    Ok(ParsedNpmLockfile {
        version,
        packages,
        dev_optional_paths,
        direct_pins,
    })
}

/// Parse npm `package-lock.json` content from a string.
pub fn parse_str(content: &str, lockfile_version: u32) -> Result<Vec<MigratedPackage>, LpmError> {
    let lockfile = decode_lockfile(content, false)?;
    let detected_version = lockfile_version_from_field(lockfile.lockfile_version.as_ref())?;
    if detected_version != lockfile_version {
        return Err(LpmError::Migrate(format!(
            "npm lockfile version changed while parsing: detected {detected_version}, expected {lockfile_version}"
        )));
    }
    parse_lockfile_maps(lockfile, detected_version)
}

fn decode_lockfile(content: &str, allow_missing_resolved: bool) -> Result<NpmLockfile, LpmError> {
    let mut deserializer = serde_json::Deserializer::from_str(content);
    let lockfile = NpmLockfileSeed {
        allow_missing_resolved,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value))
    .map_err(|error| LpmError::Migrate(format!("invalid package-lock.json: {error}")))?;
    Ok(lockfile)
}

/// Read and validate `lockfileVersion` from a parsed package-lock snapshot.
pub fn lockfile_version_from_value(json: &Value) -> Result<u32, LpmError> {
    lockfile_version_from_field(json.get("lockfileVersion"))
}

pub(crate) fn lockfile_version_from_field_pub(value: Option<&Value>) -> Result<u32, LpmError> {
    lockfile_version_from_field(value)
}

fn lockfile_version_from_field(value: Option<&Value>) -> Result<u32, LpmError> {
    let value = value.ok_or_else(|| {
        LpmError::Migrate("package-lock.json is missing lockfileVersion".to_string())
    })?;
    let raw = value.as_u64().ok_or_else(|| {
        LpmError::Migrate("package-lock.json has a non-integer lockfileVersion".to_string())
    })?;
    let version = u32::try_from(raw).map_err(|_| {
        LpmError::Migrate(format!(
            "package-lock.json lockfileVersion {raw} exceeds the supported integer range"
        ))
    })?;
    if !(1..=4).contains(&version) {
        return Err(LpmError::Migrate(format!(
            "unsupported npm lockfile version {version}; supported versions are 1, 2, 3, and 4"
        )));
    }
    Ok(version)
}

fn parse_lockfile_maps(
    lockfile: NpmLockfile,
    lockfile_version: u32,
) -> Result<Vec<MigratedPackage>, LpmError> {
    parse_lockfile_maps_with_meta(lockfile, lockfile_version).map(|(packages, _, _)| packages)
}

fn parse_lockfile_maps_with_meta(
    lockfile: NpmLockfile,
    lockfile_version: u32,
) -> Result<
    (
        Vec<MigratedPackage>,
        HashSet<String>,
        crate::DirectImporterPins,
    ),
    LpmError,
> {
    if !(1..=4).contains(&lockfile_version) {
        return Err(LpmError::Migrate(format!(
            "unsupported npm lockfile version {lockfile_version}; supported versions are 1, 2, 3, and 4"
        )));
    }
    if let Some(packages) = lockfile.packages {
        let dev_optional_paths: HashSet<String> = packages
            .entries
            .iter()
            .filter(|entry| entry.is_dev_optional)
            .map(|entry| entry.key.clone())
            .collect();
        let direct_pins = packages.direct_pins.clone();
        return finalize_v2_decoded(packages).map(|pkgs| (pkgs, dev_optional_paths, direct_pins));
    }
    if lockfile_version == 1 {
        return match lockfile.dependencies {
            Some(V1Dependencies::Map(entries)) => {
                let dev_optional_paths: HashSet<String> = entries
                    .iter()
                    .filter(|entry| entry.is_dev_optional)
                    .map(|entry| entry.key.clone())
                    .collect();
                let mut direct_pins = crate::DirectImporterPins::new();
                let mut root_pins = std::collections::BTreeMap::new();
                for entry in &entries {
                    if let Some(local_name) = entry.key.strip_prefix("node_modules/")
                        && !local_name.contains("/node_modules/")
                        && lpm_semver::Version::parse(&entry.version).is_ok()
                    {
                        root_pins.insert(local_name.to_owned(), entry.version.clone());
                    }
                }
                if !root_pins.is_empty() {
                    direct_pins.insert(".".to_owned(), root_pins);
                }
                finalize_entries(entries).map(|pkgs| (pkgs, dev_optional_paths, direct_pins))
            }
            Some(V1Dependencies::NonMap) => Err(LpmError::Migrate(
                "npm dependencies must be a package map".to_string(),
            )),
            None => Err(LpmError::Migrate(
                "package-lock.json has no 'packages' or 'dependencies' block".to_string(),
            )),
        };
    }
    Err(LpmError::Migrate(
        "package-lock.json has no 'packages' or 'dependencies' block".to_string(),
    ))
}

/// Parse a previously decoded package-lock snapshot.
pub fn parse_value(json: &Value, lockfile_version: u32) -> Result<Vec<MigratedPackage>, LpmError> {
    if !(1..=4).contains(&lockfile_version) {
        return Err(LpmError::Migrate(format!(
            "unsupported npm lockfile version {lockfile_version}; supported versions are 1, 2, 3, and 4"
        )));
    }

    // v2 and v3 both have "packages" — prefer it over "dependencies"
    if let Some(packages) = json.get("packages").and_then(|p| p.as_object()) {
        return parse_packages_block(packages);
    }

    // v1 fallback: use "dependencies" block
    if lockfile_version <= 1
        && let Some(deps) = json.get("dependencies").and_then(|d| d.as_object())
    {
        return parse_dependencies_block(deps);
    }

    Err(LpmError::Migrate(
        "package-lock.json has no 'packages' or 'dependencies' block".to_string(),
    ))
}

/// Extract direct per-importer locked semver versions from an npm lockfile snapshot
/// using the bounded streaming parser.
pub fn extract_direct_pins(content: &str) -> crate::DirectImporterPins {
    parse_snapshot(content)
        .map(|parsed| parsed.direct_pins)
        .unwrap_or_default()
}

fn resolve_npm_direct_pin_from_versions(
    version_by_key: &HashMap<String, Option<String>>,
    importer_key: &str,
    dep_name: &str,
) -> Option<String> {
    let mut prefix = importer_key;
    loop {
        let candidate = if prefix.is_empty() {
            format!("node_modules/{dep_name}")
        } else {
            format!("{prefix}/node_modules/{dep_name}")
        };
        if let Some(version_opt) = version_by_key.get(&candidate) {
            return version_opt.clone();
        }
        if prefix.is_empty() {
            break;
        }
        prefix = prefix.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    None
}

fn should_keep_package_entry(
    has_resolved: bool,
    has_integrity: bool,
    is_bundled: bool,
    allow_missing_resolved: bool,
    version: Option<&str>,
) -> bool {
    if allow_missing_resolved {
        has_resolved || has_integrity
    } else {
        has_resolved
            || (has_integrity && !is_bundled)
            || (!is_bundled
                && version.is_some_and(|raw| {
                    let (effective, _) = split_v1_alias(raw);
                    lpm_semver::Version::parse(&effective).is_ok()
                }))
    }
}

/// Return the normalized identity of one registry-backed v2/v3/v4 package row.
pub fn registry_package_identity<'a>(
    key: &str,
    value: &'a Value,
) -> Result<Option<(String, &'a str)>, LpmError> {
    let in_bundle = value
        .get("inBundle")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_resolved = value.get("resolved").and_then(Value::as_str).is_some();
    let has_integrity = value.get("integrity").and_then(Value::as_str).is_some();
    let version = value.get("version").and_then(Value::as_str);
    if key.is_empty()
        || value.get("link").and_then(Value::as_bool).unwrap_or(false)
        || !key.contains("node_modules/")
        || !should_keep_package_entry(has_resolved, has_integrity, in_bundle, false, version)
    {
        return Ok(None);
    }
    validate_package_path(key)?;
    let name = extract_name_from_key(key).ok_or_else(|| {
        LpmError::Migrate(format!(
            "package-lock.json contains an invalid package path: {key}"
        ))
    })?;
    let Some(version) = version else {
        return Ok(None);
    };
    if !has_resolved && !has_integrity && !lpm_lockfile::is_valid_package_name(&name) {
        return Ok(None);
    }
    Ok(Some((name, version)))
}

fn validate_package_path(raw: &str) -> Result<(), LpmError> {
    if raw.len() > MAX_NPM_PACKAGE_PATH_BYTES {
        return Err(LpmError::Migrate(format!(
            "package-lock.json package path length exceeds {MAX_NPM_PACKAGE_PATH_BYTES} bytes"
        )));
    }
    let path = Path::new(raw);
    if raw.contains('\\')
        || raw
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(LpmError::Migrate(format!(
            "package-lock.json contains an unsafe package path: {raw}"
        )));
    }
    let mut components = raw.split('/');
    let marker_found = components
        .by_ref()
        .any(|component| component == "node_modules");
    if !marker_found {
        return Err(invalid_package_path(raw));
    }

    let mut depth = 0usize;
    loop {
        depth += 1;
        if depth > MAX_NPM_PACKAGE_DEPTH {
            return Err(LpmError::Migrate(format!(
                "package-lock.json package path exceeds the maximum nesting depth of {MAX_NPM_PACKAGE_DEPTH}"
            )));
        }

        let Some(first) = components.next() else {
            return Err(invalid_package_path(raw));
        };
        if first.is_empty() {
            return Err(invalid_package_path(raw));
        }
        if let Some(scope) = first.strip_prefix('@')
            && (scope.is_empty()
                || components
                    .next()
                    .is_none_or(|package_name| package_name.is_empty()))
        {
            return Err(invalid_package_path(raw));
        }

        match components.next() {
            None => break,
            Some("node_modules") => {}
            Some(_) => return Err(invalid_package_path(raw)),
        }
    }
    Ok(())
}

fn invalid_package_path(raw: &str) -> LpmError {
    LpmError::Migrate(format!(
        "package-lock.json contains an invalid package path: {raw}"
    ))
}

/// Intermediate entry collected during first pass.
struct RawEntry {
    name: String,
    version: String,
    /// The name the package is published under, when an npm alias or a
    /// tarball whose manifest names itself otherwise installs it as `name`.
    registry_name: Option<String>,
    /// Whether npm fetched the package from a URL a dependency spec names.
    fetched_from_spec: bool,
    resolved: Option<String>,
    integrity: Option<String>,
    is_optional: bool,
    is_dev: bool,
    is_dev_optional: bool,
    /// Dependency names declared by this package (semver ranges, not exact versions).
    dep_names: Vec<String>,
    /// The full key in the packages map (for nested resolution).
    key: String,
}

/// Extract the package name from a `node_modules/...` key.
///
/// Handles:
/// - `"node_modules/express"` → `"express"`
/// - `"node_modules/@scope/pkg"` → `"@scope/pkg"`
/// - `"node_modules/a/node_modules/b"` → `"b"`
/// - `"node_modules/a/node_modules/@scope/pkg"` → `"@scope/pkg"`
fn extract_name_from_key(key: &str) -> Option<String> {
    let mut components = key.rsplit('/');
    let package_name = components.next()?;
    if let Some(scope) = components
        .next()
        .filter(|component| component.starts_with('@'))
    {
        let mut name = String::with_capacity(scope.len() + 1 + package_name.len());
        name.push_str(scope);
        name.push('/');
        name.push_str(package_name);
        Some(name)
    } else {
        Some(package_name.to_string())
    }
}

/// Parse the v2/v3 `packages` block.
fn finalize_v2_decoded(decoded: V2PackagesDecoded) -> Result<Vec<MigratedPackage>, LpmError> {
    let V2PackagesDecoded {
        mut entries,
        url_specs,
        direct_pins: _,
    } = decoded;
    enforce_package_limit(entries.len())?;

    let mut dependency_edge_count = 0usize;
    for entry in &mut entries {
        dependency_edge_count = dependency_edge_count
            .checked_add(entry.dep_names.len())
            .ok_or_else(|| {
                LpmError::Internal("npm dependency edge count overflowed".to_string())
            })?;
        if dependency_edge_count > MAX_NPM_DEPENDENCY_EDGES {
            return Err(LpmError::Migrate(format!(
                "npm lockfile contains more than {MAX_NPM_DEPENDENCY_EDGES} dependency edges"
            )));
        }
        if !url_specs.is_empty()
            && let Some(resolved) = entry.resolved.as_deref()
        {
            entry.fetched_from_spec = url_specs
                .get(entry.name.as_str())
                .is_some_and(|urls| urls.contains(without_fragment(resolved)));
        }
    }

    finalize_entries(entries)
}

struct OptString(Option<String>);

impl<'de> Deserialize<'de> for OptString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OptStringVisitor;

        impl<'de> Visitor<'de> for OptStringVisitor {
            type Value = OptString;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptString(Some(v)))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }
        }

        deserializer.deserialize_any(OptStringVisitor)
    }
}

struct OptBool(bool);

impl<'de> Deserialize<'de> for OptBool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OptBoolVisitor;

        impl<'de> Visitor<'de> for OptBoolVisitor {
            type Value = OptBool;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OptBool(v))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptBool(false))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptBool(false))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptBool(false))
            }
        }

        deserializer.deserialize_any(OptBoolVisitor)
    }
}

struct OptCowStr<'de>(Option<Cow<'de, str>>);

impl<'de> Deserialize<'de> for OptCowStr<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OptCowStrVisitor;

        impl<'de> Visitor<'de> for OptCowStrVisitor {
            type Value = OptCowStr<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(OptCowStr(Some(Cow::Borrowed(v))))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptCowStr(Some(Cow::Owned(v.to_owned()))))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptCowStr(Some(Cow::Owned(v))))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptCowStr(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptCowStr(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptCowStr(None))
            }
        }

        deserializer.deserialize_any(OptCowStrVisitor)
    }
}

struct V2DepMapSeed<'a> {
    collect_names: Option<&'a mut Vec<String>>,
    declared_count: Option<&'a mut usize>,
    url_specs: &'a mut HashMap<String, HashSet<String>>,
}

impl<'de> DeserializeSeed<'de> for V2DepMapSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V2DepMapVisitor<'a> {
            collect_names: Option<&'a mut Vec<String>>,
            declared_count: Option<&'a mut usize>,
            url_specs: &'a mut HashMap<String, HashSet<String>>,
        }

        impl<'de> Visitor<'de> for V2DepMapVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a dependency map or non-object value")
            }

            fn visit_map<A>(mut self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while let Some(dep_name) = map.next_key::<Cow<'de, str>>()? {
                    let spec = map.next_value::<OptCowStr<'de>>()?.0;
                    if let Some(spec) = spec
                        && (spec.starts_with("https://") || spec.starts_with("http://"))
                    {
                        let url = without_fragment(spec.as_ref());
                        if let Some(urls) = self.url_specs.get_mut(dep_name.as_ref()) {
                            if !urls.contains(url) {
                                urls.insert(url.to_owned());
                            }
                        } else {
                            let mut urls = HashSet::with_capacity(1);
                            urls.insert(url.to_owned());
                            self.url_specs.insert(dep_name.as_ref().to_owned(), urls);
                        }
                    }
                    if let Some(count) = self.declared_count.as_deref_mut() {
                        *count = count.saturating_add(1);
                    }
                    if let Some(names) = self.collect_names.as_deref_mut()
                        && names.len() <= MAX_NPM_DEPENDENCIES_PER_PACKAGE
                    {
                        names.push(dep_name.into_owned());
                    }
                }
                Ok(())
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(())
            }
        }

        deserializer.deserialize_any(V2DepMapVisitor {
            collect_names: self.collect_names,
            declared_count: self.declared_count,
            url_specs: self.url_specs,
        })
    }
}

struct V2PackageEntrySeed<'a> {
    may_keep: bool,
    collect_pins: bool,
    url_specs: &'a mut HashMap<String, HashSet<String>>,
}

struct V2PackageEntry {
    link: bool,
    in_bundle: bool,
    version: Option<String>,
    name: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    is_optional: bool,
    is_dev: bool,
    is_dev_optional: bool,
    declared_dep_count: usize,
    dep_names: Vec<String>,
}

impl<'de> DeserializeSeed<'de> for V2PackageEntrySeed<'_> {
    type Value = Option<V2PackageEntry>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V2PackageEntryVisitor<'a> {
            may_keep: bool,
            collect_pins: bool,
            url_specs: &'a mut HashMap<String, HashSet<String>>,
        }

        impl<'de> Visitor<'de> for V2PackageEntryVisitor<'_> {
            type Value = Option<V2PackageEntry>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an npm v2/v3 package entry")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entry = V2PackageEntry {
                    link: false,
                    in_bundle: false,
                    version: None,
                    name: None,
                    resolved: None,
                    integrity: None,
                    is_optional: false,
                    is_dev: false,
                    is_dev_optional: false,
                    declared_dep_count: 0,
                    dep_names: Vec::new(),
                };
                while let Some(field) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match field.as_ref() {
                        "link" => entry.link = map.next_value::<OptBool>()?.0,
                        "inBundle" => entry.in_bundle = map.next_value::<OptBool>()?.0,
                        "version" => entry.version = map.next_value::<OptString>()?.0,
                        "name" => entry.name = map.next_value::<OptString>()?.0,
                        "resolved" => entry.resolved = map.next_value::<OptString>()?.0,
                        "integrity" => entry.integrity = map.next_value::<OptString>()?.0,
                        "optional" => entry.is_optional = map.next_value::<OptBool>()?.0,
                        "dev" => entry.is_dev = map.next_value::<OptBool>()?.0,
                        "devOptional" => entry.is_dev_optional = map.next_value::<OptBool>()?.0,
                        "dependencies" | "optionalDependencies" => {
                            let collect = self.may_keep || self.collect_pins;
                            map.next_value_seed(V2DepMapSeed {
                                collect_names: collect.then_some(&mut entry.dep_names),
                                declared_count: collect.then_some(&mut entry.declared_dep_count),
                                url_specs: self.url_specs,
                            })?;
                        }
                        "devDependencies" => {
                            if !self.may_keep && self.collect_pins {
                                map.next_value_seed(V2DepMapSeed {
                                    collect_names: Some(&mut entry.dep_names),
                                    declared_count: Some(&mut entry.declared_dep_count),
                                    url_specs: self.url_specs,
                                })?;
                            } else {
                                map.next_value_seed(V2DepMapSeed {
                                    collect_names: None,
                                    declared_count: None,
                                    url_specs: self.url_specs,
                                })?;
                            }
                        }
                        "peerDependencies" => {
                            map.next_value_seed(V2DepMapSeed {
                                collect_names: None,
                                declared_count: None,
                                url_specs: self.url_specs,
                            })?;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(Some(entry))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(V2PackageEntryVisitor {
            may_keep: self.may_keep,
            collect_pins: self.collect_pins,
            url_specs: self.url_specs,
        })
    }
}

struct V2PackagesSeed {
    allow_missing_resolved: bool,
}

impl<'de> DeserializeSeed<'de> for V2PackagesSeed {
    type Value = V2PackagesDecoded;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V2PackagesVisitor {
            allow_missing_resolved: bool,
        }

        impl<'de> Visitor<'de> for V2PackagesVisitor {
            type Value = V2PackagesDecoded;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a package map with at most {MAX_PACKAGES} entries"
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let collect_pins = !self.allow_missing_resolved;
                let capacity = map.size_hint().unwrap_or(0).min(1024);
                let mut slots: Vec<Option<RawEntry>> = Vec::with_capacity(capacity);
                let mut slot_by_key: HashMap<String, usize> = HashMap::with_capacity(capacity);
                let mut url_specs: HashMap<String, HashSet<String>> = HashMap::new();
                let mut importers: Vec<(String, Vec<String>)> = Vec::new();
                let mut version_by_key: HashMap<String, Option<String>> = if collect_pins {
                    HashMap::with_capacity(capacity)
                } else {
                    HashMap::new()
                };
                let mut entry_count = 0usize;

                while let Some(key) = map.next_key::<String>()? {
                    if entry_count == MAX_PACKAGES {
                        return Err(de::Error::custom(format!(
                            "package map exceeds the {MAX_PACKAGES}-entry limit"
                        )));
                    }
                    let may_keep = !key.is_empty() && key.contains("node_modules/");
                    let decoded = map.next_value_seed(V2PackageEntrySeed {
                        may_keep,
                        collect_pins,
                        url_specs: &mut url_specs,
                    })?;
                    entry_count += 1;

                    if !may_keep {
                        if collect_pins
                            && let Some(mut imp) = decoded
                            && !imp.link
                            && !imp.dep_names.is_empty()
                        {
                            if imp.declared_dep_count > MAX_NPM_DEPENDENCIES_PER_PACKAGE {
                                return Err(de::Error::custom(
                                    "npm importer declares more than 10,000 dependencies",
                                ));
                            }
                            imp.dep_names.sort_unstable();
                            imp.dep_names.dedup();
                            importers.push((key, imp.dep_names));
                        }
                        continue;
                    }

                    if collect_pins && let Some(pkg) = decoded.as_ref() {
                        let pin_ver = (!pkg.link)
                            .then_some(pkg.version.as_deref())
                            .flatten()
                            .filter(|v| lpm_semver::Version::parse(v).is_ok())
                            .map(str::to_owned);
                        version_by_key.insert(key.clone(), pin_ver);
                    }

                    let maybe_entry = match decoded {
                        Some(mut pkg)
                            if !pkg.link
                                && should_keep_package_entry(
                                    pkg.resolved.is_some(),
                                    pkg.integrity.is_some(),
                                    pkg.in_bundle,
                                    self.allow_missing_resolved,
                                    pkg.version.as_deref(),
                                ) =>
                        {
                            validate_package_path(&key).map_err(de::Error::custom)?;
                            let name = extract_name_from_key(&key).ok_or_else(|| {
                                de::Error::custom(format!(
                                    "package-lock.json contains an invalid package path: {key}"
                                ))
                            })?;
                            if pkg.resolved.is_none()
                                && pkg.integrity.is_none()
                                && !lpm_lockfile::is_valid_package_name(&name)
                            {
                                None
                            } else if let Some(version) = pkg.version {
                                if pkg.declared_dep_count > MAX_NPM_DEPENDENCIES_PER_PACKAGE {
                                    return Err(de::Error::custom(format!(
                                        "npm package {name} declares more than 10,000 dependencies"
                                    )));
                                }
                                pkg.dep_names.sort_unstable();
                                pkg.dep_names.dedup();
                                let registry_name =
                                    pkg.name.filter(|registry_name| registry_name != &name);
                                Some(RawEntry {
                                    name,
                                    version,
                                    registry_name,
                                    fetched_from_spec: false,
                                    resolved: pkg.resolved,
                                    integrity: pkg.integrity,
                                    is_optional: pkg.is_optional,
                                    is_dev: pkg.is_dev,
                                    is_dev_optional: pkg.is_dev_optional,
                                    dep_names: pkg.dep_names,
                                    key: key.clone(),
                                })
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };

                    if let Some(&existing_slot) = slot_by_key.get(&key) {
                        slots[existing_slot] = maybe_entry;
                    } else if let Some(entry) = maybe_entry {
                        let slot = slots.len();
                        slots.push(Some(entry));
                        slot_by_key.insert(key, slot);
                    }
                }

                let mut direct_pins = crate::DirectImporterPins::new();
                for (importer_key, dep_names) in importers {
                    let mut imp_pins = std::collections::BTreeMap::new();
                    for dep_name in dep_names {
                        if let Some(version) = resolve_npm_direct_pin_from_versions(
                            &version_by_key,
                            &importer_key,
                            &dep_name,
                        ) {
                            imp_pins.insert(dep_name, version);
                        }
                    }
                    if !imp_pins.is_empty() {
                        let normalized = if importer_key.is_empty() {
                            ".".to_owned()
                        } else {
                            importer_key.trim_start_matches("./").replace('\\', "/")
                        };
                        direct_pins.insert(normalized, imp_pins);
                    }
                }

                let entries = slots.into_iter().flatten().collect();
                Ok(V2PackagesDecoded {
                    entries,
                    url_specs,
                    direct_pins,
                })
            }
        }

        deserializer.deserialize_map(V2PackagesVisitor {
            allow_missing_resolved: self.allow_missing_resolved,
        })
    }
}

/// Parse the v2/v3 `packages` block from an already-decoded JSON DOM.
fn parse_packages_block(
    packages: &serde_json::Map<String, Value>,
) -> Result<Vec<MigratedPackage>, LpmError> {
    enforce_package_limit(packages.len())?;
    let mut entries = Vec::with_capacity(packages.len().min(1024));
    let mut dependency_edge_count = 0usize;
    let url_specs = declared_url_specs(packages);

    for (key, value) in packages {
        let Some((name, version)) = registry_package_identity(key, value)? else {
            continue;
        };
        let version = version.to_string();

        let resolved = value
            .get("resolved")
            .and_then(|v| v.as_str())
            .map(String::from);
        let fetched_from_spec = resolved.as_deref().is_some_and(|resolved| {
            url_specs.contains(&(name.as_str(), without_fragment(resolved)))
        });
        let registry_name = value
            .get("name")
            .and_then(Value::as_str)
            .filter(|registry_name| *registry_name != name)
            .map(str::to_owned);

        let integrity = value
            .get("integrity")
            .and_then(|v| v.as_str())
            .map(String::from);
        let is_optional = value
            .get("optional")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let is_dev = value.get("dev").and_then(|v| v.as_bool()).unwrap_or(false);
        let is_dev_optional = value
            .get("devOptional")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let dep_names = dependency_names(value, &name, &mut dependency_edge_count)?;

        entries.push(RawEntry {
            name,
            version,
            registry_name,
            fetched_from_spec,
            resolved,
            integrity,
            is_optional,
            is_dev,
            is_dev_optional,
            dep_names,
            key: key.clone(),
        });
    }

    finalize_entries(entries)
}

/// Every dependency a package row declares by an `http(s)` URL, as its name
/// and that URL. npm records such a dependency's `resolved` as that URL and
/// fetches it from there, not from a registry.
fn declared_url_specs(packages: &serde_json::Map<String, Value>) -> HashSet<(&str, &str)> {
    const SPEC_FIELDS: [&str; 4] = [
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "peerDependencies",
    ];
    packages
        .values()
        .flat_map(|package| {
            SPEC_FIELDS
                .iter()
                .filter_map(|field| package.get(*field).and_then(Value::as_object))
                .flatten()
        })
        .filter_map(|(dependency, spec)| Some((dependency.as_str(), spec.as_str()?)))
        .filter(|(_, spec)| spec.starts_with("https://") || spec.starts_with("http://"))
        .map(|(dependency, spec)| (dependency, without_fragment(spec)))
        .collect()
}

#[inline]
fn without_fragment(url: &str) -> &str {
    url.split_once('#').map_or(url, |(url, _)| url)
}

/// A v1 lockfile records an aliased package's version as
/// `npm:<name>@<version>`: the version, and the name its registry
/// publishes it as.
fn split_v1_alias(version: &str) -> (String, Option<String>) {
    version
        .strip_prefix("npm:")
        .and_then(|target| {
            let at = target.rfind('@').filter(|&at| at > 0)?;
            Some((target[at + 1..].to_owned(), Some(target[..at].to_owned())))
        })
        .unwrap_or_else(|| (version.to_owned(), None))
}

fn dependency_names(
    value: &Value,
    package_name: &str,
    aggregate_count: &mut usize,
) -> Result<Vec<String>, LpmError> {
    let dependencies = value.get("dependencies").and_then(Value::as_object);
    let optional_dependencies = value.get("optionalDependencies").and_then(Value::as_object);
    let declared_count = dependencies.map_or(0, serde_json::Map::len)
        + optional_dependencies.map_or(0, serde_json::Map::len);
    if declared_count > MAX_NPM_DEPENDENCIES_PER_PACKAGE {
        return Err(LpmError::Migrate(format!(
            "npm package {package_name} declares more than 10,000 dependencies"
        )));
    }

    let mut names = Vec::with_capacity(declared_count);
    if let Some(dependencies) = dependencies {
        names.extend(dependencies.keys().cloned());
    }
    if let Some(optional_dependencies) = optional_dependencies {
        names.extend(optional_dependencies.keys().cloned());
    }
    names.sort_unstable();
    names.dedup();

    *aggregate_count = aggregate_count
        .checked_add(names.len())
        .ok_or_else(|| LpmError::Internal("npm dependency edge count overflowed".to_string()))?;
    if *aggregate_count > MAX_NPM_DEPENDENCY_EDGES {
        return Err(LpmError::Migrate(format!(
            "npm lockfile contains more than {MAX_NPM_DEPENDENCY_EDGES} dependency edges"
        )));
    }
    Ok(names)
}

struct NpmScopeIndex<'a> {
    parents: Vec<Option<usize>>,
    package_scopes: Vec<usize>,
    visible_versions: HashMap<(usize, &'a str), &'a str>,
}

impl<'a> NpmScopeIndex<'a> {
    fn new(entries: &'a [RawEntry]) -> Result<Self, LpmError> {
        let mut scope_paths = Vec::with_capacity(entries.len() + 1);
        let mut scope_by_path = HashMap::with_capacity(entries.len() + 1);
        scope_paths.push("");
        scope_by_path.insert("", 0usize);

        for entry in entries {
            let mut scope_path = entry.key.as_str();
            loop {
                if !scope_by_path.contains_key(scope_path) {
                    let scope_id = scope_paths.len();
                    scope_paths.push(scope_path);
                    scope_by_path.insert(scope_path, scope_id);
                }
                let Some((parent, _)) = split_package_location(scope_path) else {
                    break;
                };
                if parent.is_empty() {
                    break;
                }
                scope_path = parent;
            }
        }

        let mut parents = Vec::with_capacity(scope_paths.len());
        for scope_path in &scope_paths {
            if scope_path.is_empty() {
                parents.push(None);
                continue;
            }
            let parent_path = split_package_location(scope_path).map_or("", |(parent, _)| parent);
            parents.push(scope_by_path.get(parent_path).copied().or(Some(0)));
        }

        let mut package_scopes = Vec::with_capacity(entries.len());
        let mut visible_versions = HashMap::with_capacity(entries.len());
        for entry in entries {
            let package_scope =
                scope_by_path
                    .get(entry.key.as_str())
                    .copied()
                    .ok_or_else(|| {
                        LpmError::Internal(format!(
                            "package-lock.json lost the package scope for {}",
                            entry.key
                        ))
                    })?;
            package_scopes.push(package_scope);
            let (parent_path, _) = split_package_location(&entry.key).ok_or_else(|| {
                LpmError::Migrate(format!(
                    "package-lock.json contains an invalid package path: {}",
                    entry.key
                ))
            })?;
            let parent_scope = scope_by_path.get(parent_path).copied().ok_or_else(|| {
                LpmError::Internal(format!(
                    "package-lock.json lost the parent package scope for {}",
                    entry.key
                ))
            })?;
            visible_versions.insert((parent_scope, entry.name.as_str()), entry.version.as_str());
        }

        Ok(Self {
            parents,
            package_scopes,
            visible_versions,
        })
    }

    fn resolve(&self, package_index: usize, dependency: &str) -> Option<&'a str> {
        let mut scope = Some(self.package_scopes[package_index]);
        while let Some(scope_id) = scope {
            if let Some(version) = self.visible_versions.get(&(scope_id, dependency)) {
                return Some(*version);
            }
            scope = self.parents[scope_id];
        }
        None
    }
}

fn split_package_location(path: &str) -> Option<(&str, &str)> {
    const MARKER: &str = "node_modules/";
    let marker_start = path.rfind(MARKER)?;
    let parent = path[..marker_start]
        .strip_suffix('/')
        .unwrap_or(&path[..marker_start]);
    Some((parent, &path[marker_start + MARKER.len()..]))
}

fn finalize_entries(entries: Vec<RawEntry>) -> Result<Vec<MigratedPackage>, LpmError> {
    if entries.iter().all(|entry| entry.dep_names.is_empty()) {
        let result = entries
            .into_iter()
            .map(|entry| migrated_package(entry, Vec::new()))
            .collect();
        return sort_and_validate_packages(result);
    }

    let scope_index = NpmScopeIndex::new(&entries)?;
    let mut resolved_dependencies = Vec::with_capacity(entries.len());
    let mut unresolved_count = 0usize;
    for (package_index, entry) in entries.iter().enumerate() {
        let mut dependencies = Vec::with_capacity(entry.dep_names.len());
        for dependency in &entry.dep_names {
            if let Some(version) = scope_index.resolve(package_index, dependency) {
                dependencies.push((dependency.clone(), version.to_string()));
            } else {
                unresolved_count += 1;
            }
        }
        resolved_dependencies.push(dependencies);
    }
    drop(scope_index);

    if unresolved_count > 0 {
        warn!(
            unresolved_count,
            "could not resolve dependency versions from visible npm package scopes"
        );
    }

    let mut result = Vec::with_capacity(entries.len());
    for (entry, dependencies) in entries.into_iter().zip(resolved_dependencies) {
        result.push(migrated_package(entry, dependencies));
    }
    sort_and_validate_packages(result)
}

fn migrated_package(entry: RawEntry, dependencies: Vec<(String, String)>) -> MigratedPackage {
    let fetched_from = if entry.fetched_from_spec {
        FetchedFrom::DependencySpec
    } else {
        FetchedFrom::Registry
    };
    let published_as = entry
        .registry_name
        .filter(|published_name| *published_name != entry.name);
    MigratedPackage {
        lockfile_key: Some(entry.key),
        name: entry.name,
        version: entry.version,
        resolved: entry.resolved,
        integrity: entry.integrity,
        dependencies,
        is_optional: entry.is_optional || entry.is_dev_optional,
        is_dev: entry.is_dev,
        published_as,
        fetched_from,
    }
}

fn sort_and_validate_packages(
    mut result: Vec<MigratedPackage>,
) -> Result<Vec<MigratedPackage>, LpmError> {
    result.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.lockfile_key.cmp(&b.lockfile_key))
    });
    enforce_package_limit(result.len())?;
    Ok(result)
}

#[derive(Default)]
struct V1DecodeState {
    entries: Vec<RawEntry>,
    package_count: usize,
    dependency_edge_count: usize,
    root_was_map: bool,
    allow_missing_resolved: bool,
}

struct V1DependenciesSeed<'a> {
    state: &'a mut V1DecodeState,
    parent_path: String,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for V1DependenciesSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(V1DependenciesVisitor {
            state: self.state,
            parent_path: self.parent_path,
            depth: self.depth,
        })
    }
}

struct V1DependenciesVisitor<'a> {
    state: &'a mut V1DecodeState,
    parent_path: String,
    depth: usize,
}

impl<'de> Visitor<'de> for V1DependenciesVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an npm v1 dependencies map or null")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth == 0 {
            self.state.root_was_map = true;
        }
        if self.depth > MAX_V1_DEPTH {
            return Err(de::Error::custom(format!(
                "npm v1 lockfile exceeds the maximum nesting depth of {MAX_V1_DEPTH}"
            )));
        }

        while let Some(name) = map.next_key::<String>()? {
            self.state.package_count = self
                .state
                .package_count
                .checked_add(1)
                .ok_or_else(|| de::Error::custom("npm package count overflowed"))?;
            if self.state.package_count > MAX_PACKAGES {
                return Err(de::Error::custom(format!(
                    "npm package map exceeds the maximum of {MAX_PACKAGES} entries"
                )));
            }
            validate_v1_package_name(&name).map_err(de::Error::custom)?;
            let package_path =
                v1_package_path(&self.parent_path, &name).map_err(de::Error::custom)?;
            map.next_value_seed(V1PackageSeed {
                state: self.state,
                name,
                package_path,
                depth: self.depth,
            })?;
        }
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

struct V1PackageSeed<'a> {
    state: &'a mut V1DecodeState,
    name: String,
    package_path: String,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for V1PackageSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(V1PackageVisitor {
            state: self.state,
            name: self.name,
            package_path: self.package_path,
            depth: self.depth,
        })
    }
}

struct V1PackageVisitor<'a> {
    state: &'a mut V1DecodeState,
    name: String,
    package_path: String,
    depth: usize,
}

impl<'de> Visitor<'de> for V1PackageVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an npm v1 package object or null")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut version = None;
        let mut resolved = None;
        let mut integrity = None;
        let mut bundled = false;
        let mut is_optional = false;
        let mut is_dev = false;
        let mut is_dev_optional = false;
        let mut dep_names = Vec::new();
        let mut saw_dependencies = false;
        let mut saw_requires = false;

        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "version" => {
                    let value = map.next_value::<Value>()?;
                    version = value.as_str().map(String::from);
                }
                "resolved" => {
                    let value = map.next_value::<Value>()?;
                    resolved = value.as_str().map(String::from);
                }
                "integrity" => {
                    let value = map.next_value::<Value>()?;
                    integrity = value.as_str().map(String::from);
                }
                "bundled" => {
                    let value = map.next_value::<Value>()?;
                    bundled = value.as_bool().unwrap_or(false);
                }
                "optional" => {
                    let value = map.next_value::<Value>()?;
                    is_optional = value.as_bool().unwrap_or(false);
                }
                "dev" => {
                    let value = map.next_value::<Value>()?;
                    is_dev = value.as_bool().unwrap_or(false);
                }
                "devOptional" => {
                    let value = map.next_value::<Value>()?;
                    is_dev_optional = value.as_bool().unwrap_or(false);
                }
                "dependencies" => {
                    if saw_dependencies {
                        return Err(de::Error::duplicate_field("dependencies"));
                    }
                    saw_dependencies = true;
                    map.next_value_seed(V1DependenciesSeed {
                        state: self.state,
                        parent_path: self.package_path.clone(),
                        depth: self.depth + 1,
                    })?;
                }
                "requires" => {
                    if saw_requires {
                        return Err(de::Error::duplicate_field("requires"));
                    }
                    saw_requires = true;
                    dep_names = map.next_value_seed(DependencyNamesSeed)?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }

        self.state.dependency_edge_count = self
            .state
            .dependency_edge_count
            .checked_add(dep_names.len())
            .ok_or_else(|| de::Error::custom("npm dependency edge count overflowed"))?;
        if self.state.dependency_edge_count > MAX_NPM_DEPENDENCY_EDGES {
            return Err(de::Error::custom(format!(
                "npm lockfile contains more than {MAX_NPM_DEPENDENCY_EDGES} dependency edges"
            )));
        }

        if let Some(version) = version
            && !version.starts_with("file:")
            && !version.starts_with("link:")
            && should_keep_package_entry(
                resolved.is_some(),
                integrity.is_some(),
                bundled,
                self.state.allow_missing_resolved,
                Some(version.as_str()),
            )
            && (resolved.is_some()
                || integrity.is_some()
                || lpm_lockfile::is_valid_package_name(&self.name))
        {
            let (version, registry_name) = split_v1_alias(&version);
            self.state.entries.push(RawEntry {
                name: self.name,
                version,
                registry_name,
                fetched_from_spec: false,
                resolved,
                integrity,
                is_optional,
                is_dev,
                is_dev_optional,
                dep_names,
                key: self.package_path,
            });
        }
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }
}

struct DependencyNamesSeed;

impl<'de> DeserializeSeed<'de> for DependencyNamesSeed {
    type Value = Vec<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(DependencyNamesVisitor)
    }
}

struct DependencyNamesVisitor;

impl<'de> Visitor<'de> for DependencyNamesVisitor {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an npm dependency map or null")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut names = Vec::with_capacity(map.size_hint().unwrap_or(0).min(1024));
        while let Some(name) = map.next_key::<String>()? {
            if names.len() == MAX_NPM_DEPENDENCIES_PER_PACKAGE {
                return Err(de::Error::custom(
                    "npm package declares more than 10,000 dependencies",
                ));
            }
            names.push(name);
            map.next_value::<IgnoredAny>()?;
        }
        names.sort_unstable();
        Ok(names)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }
}

fn v1_package_path(parent_path: &str, package_name: &str) -> Result<String, LpmError> {
    let additional =
        usize::from(!parent_path.is_empty()) + "node_modules/".len() + package_name.len();
    let mut path = String::with_capacity(parent_path.len() + additional);
    path.push_str(parent_path);
    if !parent_path.is_empty() {
        path.push('/');
    }
    path.push_str("node_modules/");
    path.push_str(package_name);
    validate_package_path(&path)?;
    Ok(path)
}

fn parse_dependencies_block(
    deps: &serde_json::Map<String, Value>,
) -> Result<Vec<MigratedPackage>, LpmError> {
    let mut entries = Vec::with_capacity(deps.len().min(1024));
    let mut raw_package_count = 0usize;
    let mut dependency_edge_count = 0usize;
    let mut package_path = String::new();
    collect_v1_entries(
        deps,
        &mut package_path,
        &mut entries,
        &mut raw_package_count,
        &mut dependency_edge_count,
        0,
    )?;
    finalize_entries(entries)
}

const MAX_V1_DEPTH: usize = 256;

fn collect_v1_entries(
    deps: &serde_json::Map<String, Value>,
    package_path: &mut String,
    entries: &mut Vec<RawEntry>,
    package_count: &mut usize,
    dependency_edge_count: &mut usize,
    depth: usize,
) -> Result<(), LpmError> {
    if depth > MAX_V1_DEPTH {
        return Err(LpmError::Migrate(format!(
            "npm v1 lockfile exceeds the maximum nesting depth of {MAX_V1_DEPTH}"
        )));
    }
    for (name, value) in deps {
        *package_count = package_count
            .checked_add(1)
            .ok_or_else(|| LpmError::Internal("npm package count overflowed".to_string()))?;
        enforce_package_limit(*package_count)?;
        validate_v1_package_name(name)?;
        let original_path_len = package_path.len();
        if !package_path.is_empty() {
            package_path.push('/');
        }
        package_path.push_str("node_modules/");
        package_path.push_str(name);
        validate_package_path(package_path)?;

        let resolved = value.get("resolved").and_then(Value::as_str);
        let integrity = value.get("integrity").and_then(Value::as_str);
        let bundled = value
            .get("bundled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(version) = value.get("version").and_then(Value::as_str)
            && !version.starts_with("file:")
            && !version.starts_with("link:")
            && should_keep_package_entry(
                resolved.is_some(),
                integrity.is_some(),
                bundled,
                false,
                Some(version),
            )
            && (resolved.is_some()
                || integrity.is_some()
                || lpm_lockfile::is_valid_package_name(name))
        {
            let mut dep_names: Vec<String> = value
                .get("requires")
                .and_then(Value::as_object)
                .map(|requires| requires.keys().cloned().collect())
                .unwrap_or_default();
            if dep_names.len() > MAX_NPM_DEPENDENCIES_PER_PACKAGE {
                return Err(LpmError::Migrate(format!(
                    "npm package {name} declares more than 10,000 dependencies"
                )));
            }
            dep_names.sort_unstable();
            *dependency_edge_count = dependency_edge_count
                .checked_add(dep_names.len())
                .ok_or_else(|| {
                    LpmError::Internal("npm dependency edge count overflowed".to_string())
                })?;
            if *dependency_edge_count > MAX_NPM_DEPENDENCY_EDGES {
                return Err(LpmError::Migrate(format!(
                    "npm lockfile contains more than {MAX_NPM_DEPENDENCY_EDGES} dependency edges"
                )));
            }

            let (version, registry_name) = split_v1_alias(version);
            entries.push(RawEntry {
                name: name.clone(),
                version,
                registry_name,
                fetched_from_spec: false,
                resolved: resolved.map(String::from),
                integrity: integrity.map(String::from),
                is_optional: value
                    .get("optional")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                is_dev: value.get("dev").and_then(Value::as_bool).unwrap_or(false),
                is_dev_optional: value
                    .get("devOptional")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                dep_names,
                key: package_path.clone(),
            });
        }

        if let Some(nested) = value.get("dependencies").and_then(Value::as_object) {
            collect_v1_entries(
                nested,
                package_path,
                entries,
                package_count,
                dependency_edge_count,
                depth + 1,
            )?;
        }
        package_path.truncate(original_path_len);
    }
    Ok(())
}

fn validate_v1_package_name(name: &str) -> Result<(), LpmError> {
    let mut components = name.split('/');
    let Some(first) = components.next() else {
        return Err(LpmError::Migrate(
            "npm v1 package name is empty".to_string(),
        ));
    };
    let valid = if first.starts_with('@') {
        first.len() > 1
            && components.next().is_some_and(|package| !package.is_empty())
            && components.next().is_none()
    } else {
        !first.is_empty() && components.next().is_none()
    };
    if !valid || name.contains('\\') {
        return Err(LpmError::Migrate(format!(
            "npm v1 lockfile contains an invalid package name: {name}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_aliased_v3_row_names_the_package_its_registry_publishes() {
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": { "utils": "npm:@corp/utils@^1.0.0" } },
                "node_modules/utils": {
                    "name": "@corp/utils",
                    "version": "1.0.0",
                    "resolved": "https://npm.corp.example/@corp/utils/-/utils-1.0.0.tgz"
                },
                "node_modules/ms": {
                    "version": "2.1.3",
                    "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"
                }
            }
        });
        let packages = parse_value(&json, 3).unwrap();
        let utils = packages
            .iter()
            .find(|package| package.name == "utils")
            .unwrap();
        assert_eq!(utils.published_as.as_deref(), Some("@corp/utils"));
        assert_eq!(utils.fetched_from, FetchedFrom::Registry);
        let ms = packages
            .iter()
            .find(|package| package.name == "ms")
            .unwrap();
        assert_eq!(ms.fetched_from, FetchedFrom::Registry);
    }

    #[test]
    fn a_v3_row_resolved_to_a_url_a_dependency_spec_names_was_fetched_from_that_spec() {
        let tarball = "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz";
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": { "xlsx": tarball, "corp-utils": "^1.0.0" } },
                "node_modules/xlsx": { "version": "0.20.3", "resolved": tarball },
                "node_modules/corp-utils": {
                    "version": "1.0.0",
                    "resolved": "https://npm.corp.example/corp-utils/-/corp-utils-1.0.0.tgz"
                }
            }
        });
        let packages = parse_value(&json, 3).unwrap();
        let fetched_from = |name: &str| {
            packages
                .iter()
                .find(|package| package.name == name)
                .unwrap()
                .fetched_from
        };
        assert_eq!(fetched_from("xlsx"), FetchedFrom::DependencySpec);
        assert_eq!(fetched_from("corp-utils"), FetchedFrom::Registry);
    }

    #[test]
    fn a_row_resolved_to_a_url_declared_for_another_dependency_stays_a_registry_package() {
        let tarball = "https://example.test/shared-1.0.0.tgz";
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": { "shim": tarball, "corp-utils": "^1.0.0" } },
                "node_modules/shim": { "version": "1.0.0", "resolved": tarball },
                "node_modules/corp-utils": { "version": "1.0.0", "resolved": tarball }
            }
        });
        let packages = parse_value(&json, 3).unwrap();
        let fetched_from = |name: &str| {
            packages
                .iter()
                .find(|package| package.name == name)
                .unwrap()
                .fetched_from
        };
        assert_eq!(fetched_from("shim"), FetchedFrom::DependencySpec);
        assert_eq!(fetched_from("corp-utils"), FetchedFrom::Registry);
    }

    #[test]
    fn a_tarball_dependency_keeps_the_name_its_own_package_gives() {
        let tarball = "https://example.test/actual-1.0.0.tgz";
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": { "shim": tarball } },
                "node_modules/shim": { "name": "actual", "version": "1.0.0", "resolved": tarball }
            }
        });
        let packages = parse_value(&json, 3).unwrap();
        assert_eq!(packages[0].name, "shim");
        assert_eq!(packages[0].published_name(), "actual");
        assert_eq!(packages[0].fetched_from, FetchedFrom::DependencySpec);
        assert_eq!(packages[0].registry_name(), None);
    }

    #[test]
    fn an_aliased_v1_entry_records_its_version_and_the_package_its_registry_publishes() {
        let json = serde_json::json!({
            "lockfileVersion": 1,
            "dependencies": {
                "utils": {
                    "version": "npm:@corp/utils@1.0.0",
                    "resolved": "https://npm.corp.example/@corp/utils/-/utils-1.0.0.tgz"
                }
            }
        });
        let packages = parse_value(&json, 1).unwrap();
        assert_eq!(packages[0].name, "utils");
        assert_eq!(packages[0].version, "1.0.0");
        assert_eq!(packages[0].published_as.as_deref(), Some("@corp/utils"));
        assert_eq!(packages[0].fetched_from, FetchedFrom::Registry);
    }

    #[test]
    fn parse_minimal_v3() {
        let json = r#"{
            "name": "test-project",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "test-project",
                    "version": "1.0.0"
                },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-abc123"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "express");
        assert_eq!(result[0].version, "4.22.1");
        assert_eq!(
            result[0].resolved.as_deref(),
            Some("https://registry.npmjs.org/express/-/express-4.22.1.tgz")
        );
        assert_eq!(result[0].integrity.as_deref(), Some("sha512-abc123"));
    }

    #[test]
    fn parse_with_dependencies() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-aaa",
                    "dependencies": {
                        "accepts": "~1.3.8",
                        "body-parser": "1.20.3"
                    }
                },
                "node_modules/accepts": {
                    "version": "1.3.8",
                    "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
                    "integrity": "sha512-bbb"
                },
                "node_modules/body-parser": {
                    "version": "1.20.3",
                    "resolved": "https://registry.npmjs.org/body-parser/-/body-parser-1.20.3.tgz",
                    "integrity": "sha512-ccc"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        assert_eq!(result.len(), 3);

        let express = result.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 2);
        // Dependencies are sorted by name
        assert_eq!(
            express.dependencies[0],
            ("accepts".to_string(), "1.3.8".to_string())
        );
        assert_eq!(
            express.dependencies[1],
            ("body-parser".to_string(), "1.20.3".to_string())
        );
    }

    #[test]
    fn parse_scoped_packages() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/@babel/core": {
                    "version": "7.24.0",
                    "resolved": "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz",
                    "integrity": "sha512-babel"
                },
                "node_modules/@types/node": {
                    "version": "20.11.0",
                    "resolved": "https://registry.npmjs.org/@types/node/-/node-20.11.0.tgz",
                    "integrity": "sha512-types"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].name, "@babel/core");
        assert_eq!(result[0].version, "7.24.0");
        assert_eq!(result[1].name, "@types/node");
        assert_eq!(result[1].version, "20.11.0");
    }

    #[test]
    fn parse_nested_multi_version() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/debug": {
                    "version": "4.3.4",
                    "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
                    "integrity": "sha512-root"
                },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-expr",
                    "dependencies": {
                        "debug": "2.6.9"
                    }
                },
                "node_modules/express/node_modules/debug": {
                    "version": "2.6.9",
                    "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
                    "integrity": "sha512-nested"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        // Should have 3 entries: debug@4.3.4, debug@2.6.9, express
        assert_eq!(result.len(), 3);

        let debugs: Vec<_> = result.iter().filter(|p| p.name == "debug").collect();
        assert_eq!(debugs.len(), 2);
        let versions: Vec<&str> = debugs.iter().map(|d| d.version.as_str()).collect();
        assert!(versions.contains(&"4.3.4"));
        assert!(versions.contains(&"2.6.9"));

        // Express should resolve debug to 2.6.9 (nested version, not root)
        let express = result.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 1);
        assert_eq!(
            express.dependencies[0],
            ("debug".to_string(), "2.6.9".to_string())
        );
    }

    #[test]
    fn parse_skips_root_entry() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "my-app",
                    "version": "1.0.0",
                    "dependencies": { "lodash": "^4.17.21" }
                },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lodash"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "lodash");
        // Root project "my-app" should NOT appear
        assert!(result.iter().all(|p| p.name != "my-app"));
    }

    #[test]
    fn parse_skips_link_entries() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "monorepo", "version": "1.0.0" },
                "node_modules/my-lib": {
                    "resolved": "packages/my-lib",
                    "link": true
                },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lodash"
                },
                "packages/my-lib": {
                    "name": "my-lib",
                    "version": "1.0.0"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        // Only lodash should be included; my-lib is a workspace link
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "lodash");
    }

    #[test]
    fn parse_preserves_integrity() {
        let integrity = "sha512-aGVz0Rb+QLGxaNJUqL/xCRJJhoyPbLOfMQjRQmo5A2VjMbCT7BPH02LcQRbOBLXCEPE9LaXIjIvemG0TwjWbQ==";
        let json = format!(
            r#"{{
                "lockfileVersion": 3,
                "packages": {{
                    "": {{ "name": "proj", "version": "1.0.0" }},
                    "node_modules/accepts": {{
                        "version": "1.3.8",
                        "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
                        "integrity": "{integrity}"
                    }}
                }}
            }}"#
        );

        let result = parse_str(&json, 3).unwrap();
        assert_eq!(result[0].integrity.as_deref(), Some(integrity));
    }

    #[test]
    fn parse_handles_optional() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/fsevents": {
                    "version": "2.3.3",
                    "resolved": "https://registry.npmjs.org/fsevents/-/fsevents-2.3.3.tgz",
                    "integrity": "sha512-fse",
                    "optional": true
                },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lod"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        let fsevents = result.iter().find(|p| p.name == "fsevents").unwrap();
        assert!(fsevents.is_optional);

        let lodash = result.iter().find(|p| p.name == "lodash").unwrap();
        assert!(!lodash.is_optional);
    }

    #[test]
    fn parse_handles_dev() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/vitest": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/vitest/-/vitest-1.0.0.tgz",
                    "integrity": "sha512-vit",
                    "dev": true
                },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-exp"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        let vitest = result.iter().find(|p| p.name == "vitest").unwrap();
        assert!(vitest.is_dev);

        let express = result.iter().find(|p| p.name == "express").unwrap();
        assert!(!express.is_dev);
    }

    #[test]
    fn parse_handles_missing_resolved() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/linked-pkg": {
                    "version": "1.0.0",
                    "link": true
                },
                "node_modules/bare-pkg": {
                    "version": "1.0.0"
                },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lod"
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["bare-pkg", "lodash"]);
    }

    #[test]
    fn parse_v2_uses_packages_block() {
        let json = r#"{
            "name": "proj",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lodv2"
                }
            },
            "dependencies": {
                "lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lodv1-compat",
                    "dependencies": {"transitive": "1.0.0"}
                }
            }
        }"#;

        let result = parse_str(json, 2).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "lodash");
        // Should use packages block, not the v1 dependencies block
        assert_eq!(result[0].integrity.as_deref(), Some("sha512-lodv2"));
    }

    #[test]
    fn parse_v2_ignores_null_legacy_dependencies_when_packages_are_present() {
        let json = r#"{
            "lockfileVersion": 2,
            "dependencies": null,
            "packages": {
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
                }
            }
        }"#;

        let result = parse_str(json, 2).unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "lodash");
    }

    #[test]
    fn parse_v1_rejects_null_dependencies() {
        let error = parse_str(
            r#"{
                "lockfileVersion": 1,
                "dependencies": null
            }"#,
            1,
        )
        .unwrap_err();

        assert!(error.to_string().contains("must be a package map"));
    }

    #[test]
    fn parse_empty_packages() {
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "empty-proj", "version": "1.0.0" }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn parse_real_world_small() {
        let json = r#"{
            "name": "my-api",
            "version": "2.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "my-api",
                    "version": "2.0.0",
                    "dependencies": {
                        "express": "^4.22.0",
                        "cors": "^2.8.5"
                    },
                    "devDependencies": {
                        "vitest": "^1.0.0"
                    }
                },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-ePqK5MnFG2so8cWsFDfg3wEgrBqMFuPsHCMqb3vjBVQ+kDH7rMKBUB6PE/aGHkivOpFMw2naYNyGFhmi8eiDg==",
                    "dependencies": {
                        "accepts": "~1.3.8",
                        "debug": "2.6.9"
                    }
                },
                "node_modules/cors": {
                    "version": "2.8.5",
                    "resolved": "https://registry.npmjs.org/cors/-/cors-2.8.5.tgz",
                    "integrity": "sha512-KIHbLJqu73RGr/hnbrO9uBeixNGuvSQjul/jdFvS05CbVHts80oPh0BmFUf09+os9NQ7jJKbN+JQwrAJR3drNA==",
                    "dependencies": {
                        "object-assign": "^4",
                        "vary": "^1"
                    }
                },
                "node_modules/accepts": {
                    "version": "1.3.8",
                    "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
                    "integrity": "sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw=="
                },
                "node_modules/debug": {
                    "version": "4.3.4",
                    "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
                    "integrity": "sha512-debug434"
                },
                "node_modules/express/node_modules/debug": {
                    "version": "2.6.9",
                    "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
                    "integrity": "sha512-debug269"
                },
                "node_modules/object-assign": {
                    "version": "4.1.1",
                    "resolved": "https://registry.npmjs.org/object-assign/-/object-assign-4.1.1.tgz",
                    "integrity": "sha512-objassign"
                },
                "node_modules/vary": {
                    "version": "1.1.2",
                    "resolved": "https://registry.npmjs.org/vary/-/vary-1.1.2.tgz",
                    "integrity": "sha512-vary112"
                },
                "node_modules/vitest": {
                    "version": "1.2.0",
                    "resolved": "https://registry.npmjs.org/vitest/-/vitest-1.2.0.tgz",
                    "integrity": "sha512-vitest120",
                    "dev": true
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();

        // 8 packages (everything except root)
        assert_eq!(result.len(), 8);

        // Check express resolves debug to 2.6.9 (nested), not 4.3.4 (root)
        let express = result.iter().find(|p| p.name == "express").unwrap();
        let debug_dep = express
            .dependencies
            .iter()
            .find(|d| d.0 == "debug")
            .unwrap();
        assert_eq!(debug_dep.1, "2.6.9");

        // Check cors resolves its deps to root-level versions
        let cors = result.iter().find(|p| p.name == "cors").unwrap();
        assert_eq!(cors.dependencies.len(), 2);
        let oa_dep = cors
            .dependencies
            .iter()
            .find(|d| d.0 == "object-assign")
            .unwrap();
        assert_eq!(oa_dep.1, "4.1.1");
        let vary_dep = cors.dependencies.iter().find(|d| d.0 == "vary").unwrap();
        assert_eq!(vary_dep.1, "1.1.2");

        // Check vitest is dev
        let vitest = result.iter().find(|p| p.name == "vitest").unwrap();
        assert!(vitest.is_dev);

        // Two debug packages exist
        assert_eq!(result.iter().filter(|p| p.name == "debug").count(), 2);

        // All packages have integrity
        assert!(result.iter().all(|p| p.integrity.is_some()));
    }

    #[test]
    fn extract_name_basic() {
        assert_eq!(
            extract_name_from_key("node_modules/express"),
            Some("express".to_string())
        );
    }

    #[test]
    fn extract_name_scoped() {
        assert_eq!(
            extract_name_from_key("node_modules/@babel/core"),
            Some("@babel/core".to_string())
        );
    }

    #[test]
    fn extract_name_nested() {
        assert_eq!(
            extract_name_from_key("node_modules/express/node_modules/debug"),
            Some("debug".to_string())
        );
    }

    #[test]
    fn extract_name_nested_scoped() {
        assert_eq!(
            extract_name_from_key("node_modules/a/node_modules/@scope/pkg"),
            Some("@scope/pkg".to_string())
        );
    }

    #[test]
    fn parse_v1_fallback() {
        let json = r#"{
            "name": "old-project",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-lodv1"
                },
                "express": {
                    "version": "4.17.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.17.1.tgz",
                    "integrity": "sha512-exv1",
                    "requires": {
                        "debug": "2.6.9"
                    },
                    "dependencies": {
                        "debug": {
                            "version": "2.6.9",
                            "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
                            "integrity": "sha512-dbgv1"
                        }
                    }
                }
            }
        }"#;

        let result = parse_str(json, 1).unwrap();
        assert_eq!(result.len(), 3);

        let express = result.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 1);
        assert_eq!(
            express.dependencies[0],
            ("debug".to_string(), "2.6.9".to_string())
        );

        // Nested debug should also be present
        let debugs: Vec<_> = result.iter().filter(|p| p.name == "debug").collect();
        assert_eq!(debugs.len(), 1); // Only the nested one (it's the only one with `resolved`)
        assert_eq!(debugs[0].version, "2.6.9");
    }

    #[test]
    fn version_lookup_prefers_root_level_deterministic() {
        // Root-level entry should always win over nested
        let json = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "proj", "version": "1.0.0" },
                "node_modules/some-pkg/node_modules/express": {
                    "version": "4.18.0",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.18.0.tgz",
                    "integrity": "sha512-nested"
                },
                "node_modules/express": {
                    "version": "4.22.1",
                    "resolved": "https://registry.npmjs.org/express/-/express-4.22.1.tgz",
                    "integrity": "sha512-root"
                },
                "node_modules/consumer": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/consumer/-/consumer-1.0.0.tgz",
                    "integrity": "sha512-cons",
                    "dependencies": {
                        "express": "^4.0.0"
                    }
                }
            }
        }"#;

        let result = parse_str(json, 3).unwrap();
        let consumer = result.iter().find(|p| p.name == "consumer").unwrap();
        // consumer is at root level, so its dep on express should resolve to root express (4.22.1)
        assert_eq!(
            consumer.dependencies[0],
            ("express".to_string(), "4.22.1".to_string())
        );
    }

    #[test]
    fn parse_snapshot_keeps_delimiter_ambiguous_coordinates_bound_to_their_paths() {
        let parsed = parse_snapshot(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/a": {
                        "version": "b@c",
                        "resolved": "https://registry.npmjs.org/a/-/a-b-c.tgz"
                    },
                    "node_modules/a@b": {
                        "version": "c",
                        "resolved": "https://registry.npmjs.org/a-at-b/-/a-at-b-c.tgz"
                    }
                }
            }"#,
        )
        .unwrap();

        let identities_and_paths: Vec<_> = parsed
            .packages
            .iter()
            .map(|package| {
                (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.lockfile_key.as_deref(),
                )
            })
            .collect();

        assert_eq!(
            identities_and_paths,
            vec![
                ("a", "b@c", Some("node_modules/a")),
                ("a@b", "c", Some("node_modules/a@b")),
            ]
        );
    }

    #[test]
    fn v1_requires_resolve_through_the_nearest_visible_ancestor() {
        let packages = parse_str(
            r#"{
                "lockfileVersion": 1,
                "dependencies": {
                    "visible": {
                        "version": "9.0.0",
                        "resolved": "https://registry.npmjs.org/visible/-/visible-9.0.0.tgz"
                    },
                    "z-ancestor": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/z-ancestor/-/z-ancestor-1.0.0.tgz",
                        "dependencies": {
                            "branch": {
                                "version": "1.0.0",
                                "resolved": "https://registry.npmjs.org/branch/-/branch-1.0.0.tgz",
                                "dependencies": {
                                    "consumer": {
                                        "version": "1.0.0",
                                        "resolved": "https://registry.npmjs.org/consumer/-/consumer-1.0.0.tgz",
                                        "requires": {"visible": "*"}
                                    }
                                }
                            },
                            "visible": {
                                "version": "2.0.0",
                                "resolved": "https://registry.npmjs.org/visible/-/visible-2.0.0.tgz"
                            }
                        }
                    }
                }
            }"#,
            1,
        )
        .unwrap();

        let consumer = packages
            .iter()
            .find(|package| package.name == "consumer")
            .unwrap();

        assert_eq!(
            consumer.dependencies,
            vec![("visible".to_string(), "2.0.0".to_string())]
        );
    }

    #[test]
    fn v1_packages_retain_their_nested_install_paths() {
        let parsed = parse_snapshot(
            r#"{
                "lockfileVersion": 1,
                "dependencies": {
                    "a": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                        "dependencies": {
                            "dep": {
                                "version": "1.0.0",
                                "resolved": "https://registry.npmjs.org/dep/-/dep-1.0.0.tgz"
                            }
                        }
                    },
                    "dep": {
                        "version": "2.0.0",
                        "resolved": "https://registry.npmjs.org/dep/-/dep-2.0.0.tgz"
                    }
                }
            }"#,
        )
        .unwrap();

        let dep_paths: Vec<_> = parsed
            .packages
            .iter()
            .filter(|package| package.name == "dep")
            .map(|package| (package.version.as_str(), package.lockfile_key.as_deref()))
            .collect();

        assert_eq!(
            dep_paths,
            vec![
                ("1.0.0", Some("node_modules/a/node_modules/dep")),
                ("2.0.0", Some("node_modules/dep")),
            ]
        );
    }

    #[test]
    fn v3_dependency_resolution_ignores_unreachable_sibling_instances() {
        let packages = parse_str(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/a": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                        "dependencies": {"c": "1.0.0"}
                    },
                    "node_modules/b/node_modules/c": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/c/-/c-1.0.0.tgz"
                    }
                }
            }"#,
            3,
        )
        .unwrap();

        let package_a = packages.iter().find(|package| package.name == "a").unwrap();

        assert!(package_a.dependencies.is_empty());
    }

    #[test]
    fn v1_skipped_wrapper_keeps_registry_backed_descendants() {
        let packages = parse_str(
            r#"{
                "lockfileVersion": 1,
                "dependencies": {
                    "local-wrapper": {
                        "version": "file:../local-wrapper",
                        "dependencies": {
                            "registry-child": {
                                "version": "2.0.0",
                                "resolved": "https://registry.npmjs.org/registry-child/-/registry-child-2.0.0.tgz"
                            }
                        }
                    }
                }
            }"#,
            1,
        )
        .unwrap();

        assert_eq!(
            packages
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            vec!["registry-child"]
        );
    }

    #[test]
    fn overlapping_dependency_sections_emit_one_dependency_edge() {
        let packages = parse_str(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/p": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/p/-/p-1.0.0.tgz",
                        "dependencies": {"q": "1.0.0"},
                        "optionalDependencies": {"q": "1.0.0"}
                    },
                    "node_modules/q": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/q/-/q-1.0.0.tgz"
                    }
                }
            }"#,
            3,
        )
        .unwrap();

        let package_p = packages.iter().find(|package| package.name == "p").unwrap();

        assert_eq!(
            package_p.dependencies,
            vec![("q".to_string(), "1.0.0".to_string())]
        );
    }

    #[test]
    fn structurally_invalid_package_paths_are_rejected() {
        for invalid_path in [
            "node_modules/foo/bar",
            "node_modules/@scope",
            "node_modules/@scope/pkg/extra",
            "node_modules/foo/bar/node_modules/pkg",
        ] {
            let lockfile = serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    invalid_path: {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/invalid/-/invalid-1.0.0.tgz"
                    }
                }
            });

            let error = parse_str(&lockfile.to_string(), 3).unwrap_err();

            assert!(
                error.to_string().contains("invalid package path"),
                "unexpected error for {invalid_path}: {error}"
            );
        }
    }

    #[test]
    fn package_depth_counts_install_scopes_instead_of_name_substrings() {
        let mut package_path = String::new();
        for depth in 0..129 {
            if depth > 0 {
                package_path.push('/');
            }
            package_path.push_str("node_modules/@node_modules/pkg");
        }

        validate_package_path(&package_path).unwrap();
    }

    #[test]
    fn scoped_name_matching_the_install_directory_marker_is_preserved() {
        let packages = parse_str(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/@node_modules/pkg": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/@node_modules/pkg/-/pkg-1.0.0.tgz"
                    }
                }
            }"#,
            3,
        )
        .unwrap();

        assert_eq!(packages[0].name, "@node_modules/pkg");
    }

    #[test]
    fn package_dependency_count_is_bounded() {
        let mut dependencies = serde_json::Map::new();
        for index in 0..=10_000 {
            dependencies.insert(format!("dep-{index}"), Value::String("*".to_string()));
        }
        let lockfile = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "node_modules/wide": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/wide/-/wide-1.0.0.tgz",
                    "dependencies": dependencies
                }
            }
        });

        let error = parse_str(&lockfile.to_string(), 3).unwrap_err();

        assert!(error.to_string().contains("10,000 dependencies"));
    }

    #[test]
    fn aggregate_dependency_edge_limit_rejects_the_next_edge() {
        let package = serde_json::json!({"dependencies": {"dep": "*"}});
        let mut aggregate_count = MAX_NPM_DEPENDENCY_EDGES;

        let error = dependency_names(&package, "wide", &mut aggregate_count).unwrap_err();

        assert!(error.to_string().contains("dependency edges"));
    }

    #[test]
    fn aggregate_dependency_edge_limit_accepts_the_exact_boundary() {
        let package = serde_json::json!({"dependencies": {"dep": "*"}});
        let mut aggregate_count = MAX_NPM_DEPENDENCY_EDGES - 1;

        let names = dependency_names(&package, "wide", &mut aggregate_count).unwrap();

        assert_eq!(names, vec!["dep"]);
        assert_eq!(aggregate_count, MAX_NPM_DEPENDENCY_EDGES);
    }

    #[test]
    fn deeply_nested_v3_package_paths_are_rejected() {
        let mut package_path = String::new();
        for depth in 0..=MAX_V1_DEPTH {
            if depth > 0 {
                package_path.push('/');
            }
            package_path.push_str("node_modules/p");
        }
        let lockfile = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                package_path: {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/p/-/p-1.0.0.tgz"
                }
            }
        });

        let error = parse_str(&lockfile.to_string(), 3).unwrap_err();

        assert!(error.to_string().contains("nesting depth"));
    }

    #[test]
    fn excessively_long_package_paths_are_rejected() {
        let package_name = "a".repeat(32 * 1024);
        let package_path = format!("node_modules/{package_name}");
        let lockfile = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                package_path: {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/long/-/long-1.0.0.tgz"
                }
            }
        });

        let error = parse_str(&lockfile.to_string(), 3).unwrap_err();

        assert!(error.to_string().contains("path length"));
    }

    #[test]
    fn parse_no_blocks_returns_error() {
        let json = r#"{ "lockfileVersion": 3 }"#;
        let result = parse_str(json, 3);
        assert!(result.is_err());
    }

    #[test]
    fn parse_rejects_unsupported_lockfile_version_even_with_packages_block() {
        let error = parse_str(
            r#"{
                "lockfileVersion": 5,
                "packages": {
                    "node_modules/future": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/future/-/future-1.0.0.tgz"
                    }
                }
            }"#,
            5,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("unsupported npm lockfile version")
        );
    }

    #[test]
    fn parse_rejects_missing_lockfile_version() {
        let error = parse_snapshot(r#"{"packages": {}}"#).unwrap_err();

        assert!(error.to_string().contains("missing lockfileVersion"));
    }

    #[test]
    fn parse_rejects_nonnumeric_lockfile_version() {
        let error = parse_snapshot(r#"{"lockfileVersion": "3", "packages": {}}"#).unwrap_err();

        assert!(error.to_string().contains("non-integer lockfileVersion"));
    }

    #[test]
    fn parse_rejects_lockfile_version_larger_than_u32() {
        let error =
            parse_snapshot(r#"{"lockfileVersion": 4294967296, "packages": {}}"#).unwrap_err();

        assert!(error.to_string().contains("supported integer range"));
    }

    #[test]
    fn raw_package_map_limit_is_enforced_before_filtering() {
        let mut packages = serde_json::Map::new();
        for index in 0..=crate::MAX_PACKAGES {
            packages.insert(format!("skipped-{index}"), Value::Null);
        }
        let json = Value::Object(serde_json::Map::from_iter([
            ("lockfileVersion".to_string(), Value::from(3)),
            ("packages".to_string(), Value::Object(packages)),
        ]));

        let error = parse_value(&json, 3).unwrap_err();

        assert!(error.to_string().contains("200001 packages"));
    }

    #[test]
    fn raw_v1_dependency_limit_is_enforced_before_filtering() {
        let mut dependencies = serde_json::Map::new();
        for index in 0..=crate::MAX_PACKAGES {
            dependencies.insert(
                format!("filtered-{index}"),
                serde_json::json!({"version": "1.0.0"}),
            );
        }
        let json = Value::Object(serde_json::Map::from_iter([
            ("lockfileVersion".to_string(), Value::from(1)),
            ("dependencies".to_string(), Value::Object(dependencies)),
        ]));

        let error = parse_value(&json, 1).unwrap_err();

        assert!(error.to_string().contains("200001 packages"));
    }

    #[test]
    fn v1_dependency_depth_limit_fails_instead_of_truncating_inventory() {
        let mut nested = serde_json::json!({
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/sentinel/-/sentinel-1.0.0.tgz"
        });
        for depth in (0..=MAX_V1_DEPTH).rev() {
            nested = serde_json::json!({
                "version": "1.0.0",
                "resolved": format!("https://registry.npmjs.org/level-{depth}/-/level-{depth}-1.0.0.tgz"),
                "dependencies": {format!("level-{depth}"): nested}
            });
        }
        let json = serde_json::json!({
            "lockfileVersion": 1,
            "dependencies": {"root": nested}
        });

        let error = parse_value(&json, 1).unwrap_err();

        assert!(error.to_string().contains("nesting depth"));
    }

    #[test]
    fn package_map_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(crate::MAX_PACKAGES * 16);
        lockfile.push_str(r#"{"lockfileVersion":3,"packages":{"#);
        for index in 0..crate::MAX_PACKAGES {
            write!(lockfile, r#""p{index}":null,"#).unwrap();
        }
        lockfile.push_str(r#""overflow":["#);

        let error = parse_snapshot(&lockfile).unwrap_err();

        assert!(error.to_string().contains("package map exceeds"));
    }

    #[test]
    fn nested_v1_package_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(crate::MAX_PACKAGES * 18);
        lockfile.push_str(r#"{"lockfileVersion":1,"dependencies":{"root":{"dependencies":{"#);
        for index in 0..(crate::MAX_PACKAGES - 1) {
            write!(lockfile, r#""p{index}":null,"#).unwrap();
        }
        lockfile.push_str(r#""overflow":["#);

        let error = parse_snapshot(&lockfile).unwrap_err();

        assert!(error.to_string().contains("package map exceeds"));
    }

    #[test]
    fn v1_requires_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(MAX_NPM_DEPENDENCIES_PER_PACKAGE * 14);
        lockfile.push_str(
            r#"{"lockfileVersion":1,"dependencies":{"root":{"version":"1.0.0","resolved":"https://registry.npmjs.org/root/-/root-1.0.0.tgz","requires":{"#,
        );
        for index in 0..MAX_NPM_DEPENDENCIES_PER_PACKAGE {
            write!(lockfile, r#""d{index}":null,"#).unwrap();
        }
        lockfile.push_str(r#""overflow":["#);

        let error = parse_snapshot(&lockfile).unwrap_err();

        assert!(error.to_string().contains("10,000 dependencies"));
    }

    #[test]
    fn v3_package_without_resolved_but_with_integrity_is_migrated_while_bundled_is_skipped() {
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/missing-resolved": {
                    "version": "1.2.3",
                    "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                },
                "node_modules/bundled-child": {
                    "version": "2.0.0",
                    "inBundle": true,
                    "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        let parsed = parse_snapshot(&raw).expect("v3 snapshot parses");
        assert_eq!(parsed.packages.len(), 1);
        assert_eq!(parsed.packages[0].name, "missing-resolved");
        assert_eq!(parsed.packages[0].version, "1.2.3");
        assert!(parsed.packages[0].resolved.is_none());
        assert!(parsed.packages[0].integrity.is_some());

        let parsed_dom = parse_value(&json, 3).expect("v3 DOM parses");
        assert_eq!(parsed_dom.len(), 1);
        assert_eq!(parsed_dom[0].name, "missing-resolved");

        let inventory = parse_snapshot_for_inventory(&raw).expect("v3 inventory parses");
        assert_eq!(inventory.packages.len(), 2);
    }

    #[test]
    fn v3_root_bundle_dependency_with_resolved_and_integrity_is_migrated() {
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0", "bundleDependencies": ["root-bundled"] },
                "node_modules/root-bundled": {
                    "version": "2.0.0",
                    "inBundle": true,
                    "resolved": "https://registry.npmjs.org/root-bundled/-/root-bundled-2.0.0.tgz",
                    "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        let parsed = parse_snapshot(&raw).expect("v3 snapshot parses");
        assert_eq!(parsed.packages.len(), 1);
        assert_eq!(parsed.packages[0].name, "root-bundled");
        assert_eq!(parsed.packages[0].version, "2.0.0");
        assert_eq!(
            parsed.packages[0].resolved.as_deref(),
            Some("https://registry.npmjs.org/root-bundled/-/root-bundled-2.0.0.tgz")
        );
        assert!(parsed.packages[0].integrity.is_some());

        let parsed_dom = parse_value(&json, 3).expect("v3 DOM parses");
        assert_eq!(parsed_dom.len(), 1);
        assert_eq!(parsed_dom[0].name, "root-bundled");
    }

    #[test]
    fn v1_package_without_resolved_but_with_integrity_is_migrated_while_bundled_is_skipped() {
        let json = serde_json::json!({
            "lockfileVersion": 1,
            "dependencies": {
                "missing-resolved": {
                    "version": "1.2.3",
                    "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                },
                "bundled-child": {
                    "version": "2.0.0",
                    "bundled": true,
                    "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                },
                "root-bundled": {
                    "version": "3.0.0",
                    "bundled": true,
                    "resolved": "https://registry.npmjs.org/root-bundled/-/root-bundled-3.0.0.tgz",
                    "integrity": "sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=="
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        let parsed = parse_snapshot(&raw).expect("v1 snapshot parses");
        let names: Vec<&str> = parsed.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["missing-resolved", "root-bundled"]);

        let parsed_dom = parse_value(&json, 1).expect("v1 DOM parses");
        let dom_names: Vec<&str> = parsed_dom.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(dom_names, vec!["missing-resolved", "root-bundled"]);
    }

    #[test]
    fn parse_v4_lockfile() {
        let json = serde_json::json!({
            "lockfileVersion": 4,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/ms": {
                    "version": "2.1.3",
                    "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                    "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsFVVw6Qy6/M+cSyZDJhGAVoS1CNDaMhVTDcLP06bIXw=="
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        let parsed = parse_snapshot(&raw).expect("v4 snapshot parses");
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.packages.len(), 1);
        assert_eq!(parsed.packages[0].name, "ms");

        let parsed_str = parse_str(&raw, 4).expect("v4 str parses");
        assert_eq!(parsed_str.len(), 1);

        let parsed_dom = parse_value(&json, 4).expect("v4 DOM parses");
        assert_eq!(parsed_dom.len(), 1);
    }

    #[test]
    fn parse_keeps_semver_rows_without_resolved_or_integrity_unless_link_or_bundled() {
        let json = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/bare-semver": {
                    "version": "1.2.3"
                },
                "node_modules/linked-pkg": {
                    "version": "1.0.0",
                    "link": true
                },
                "node_modules/bundled-bare": {
                    "version": "2.0.0",
                    "inBundle": true
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        let parsed = parse_snapshot(&raw).expect("v3 snapshot parses");
        let names: Vec<&str> = parsed.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["bare-semver"]);

        let parsed_dom = parse_value(&json, 3).expect("v3 DOM parses");
        let dom_names: Vec<&str> = parsed_dom.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(dom_names, vec!["bare-semver"]);

        let v1_json = serde_json::json!({
            "lockfileVersion": 1,
            "dependencies": {
                "bare-v1": { "version": "1.4.0" },
                "bundled-v1": { "version": "2.0.0", "bundled": true }
            }
        });
        let v1_raw = serde_json::to_string(&v1_json).unwrap();
        let parsed_v1 = parse_snapshot(&v1_raw).expect("v1 snapshot parses");
        let v1_names: Vec<&str> = parsed_v1.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(v1_names, vec!["bare-v1"]);
    }
}
