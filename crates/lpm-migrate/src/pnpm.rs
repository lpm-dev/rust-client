//! Parser for pnpm-lock.yaml (v5, v6, and v9 formats).

use crate::{
    BoundedMap, FetchedFrom, MAX_PACKAGES, MigratedPackage, enforce_package_limit,
    read_lockfile_snapshot,
};
use lpm_common::LpmError;
use serde::Deserialize;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

// ---------------------------------------------------------------------------
// Serde types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PnpmLockfile {
    #[serde(default, rename = "lockfileVersion")]
    lockfile_version: Option<PnpmLockfileVersion>,
    #[serde(default, rename = "packageManagerDependencies")]
    package_manager_dependencies: Option<NonEmptyYamlMap>,
    #[serde(default, rename = "configDependencies")]
    config_dependencies: Option<NonEmptyYamlMap>,
    #[serde(default)]
    importers: Option<PnpmImportersSummary>,
    #[serde(default)]
    packages: BoundedMap<HashMap<String, PnpmPackage>, MAX_PACKAGES>,
    #[serde(default)]
    snapshots: BoundedMap<HashMap<String, PnpmSnapshot>, MAX_PACKAGES>,
}

struct NonEmptyYamlMap(bool);

impl<'de> Deserialize<'de> for NonEmptyYamlMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MapVisitor;

        impl<'de> Visitor<'de> for MapVisitor {
            type Value = NonEmptyYamlMap;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut non_empty = false;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    non_empty = true;
                }
                Ok(NonEmptyYamlMap(non_empty))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(NonEmptyYamlMap(false))
            }
        }

        deserializer.deserialize_any(MapVisitor)
    }
}

#[derive(Default)]
struct PnpmImportersSummary {
    importer_count: usize,
    has_bootstrap_deps: bool,
    has_project_deps: bool,
}

impl<'de> Deserialize<'de> for PnpmImportersSummary {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ImportersVisitor;

        impl<'de> Visitor<'de> for ImportersVisitor {
            type Value = PnpmImportersSummary;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a pnpm lockfile importers mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut summary = PnpmImportersSummary::default();
                while let Some((_, entry)) = map.next_entry::<IgnoredAny, PnpmImporterEntry>()? {
                    summary.importer_count = summary.importer_count.saturating_add(1);
                    summary.has_bootstrap_deps |= entry.has_bootstrap_deps;
                    summary.has_project_deps |= entry.has_project_deps;
                }
                Ok(summary)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PnpmImportersSummary::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(PnpmImportersSummary::default())
            }
        }

        deserializer.deserialize_any(ImportersVisitor)
    }
}

#[derive(Default)]
struct PnpmImporterEntry {
    has_bootstrap_deps: bool,
    has_project_deps: bool,
}

impl<'de> Deserialize<'de> for PnpmImporterEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ImporterEntryVisitor;

        impl<'de> Visitor<'de> for ImporterEntryVisitor {
            type Value = PnpmImporterEntry;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a pnpm lockfile importer mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entry = PnpmImporterEntry::default();
                while let Some(key) = map.next_key::<PnpmScalarString>()? {
                    match key.0.as_deref() {
                        Some("packageManagerDependencies" | "configDependencies") => {
                            entry.has_bootstrap_deps |= map.next_value::<NonEmptyYamlMap>()?.0;
                        }
                        Some("dependencies" | "devDependencies" | "optionalDependencies") => {
                            entry.has_project_deps |= map.next_value::<NonEmptyYamlMap>()?.0;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(entry)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PnpmImporterEntry::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(PnpmImporterEntry::default())
            }
        }

        deserializer.deserialize_any(ImporterEntryVisitor)
    }
}

struct PnpmLockfileVersion(Option<String>);

impl<'de> Deserialize<'de> for PnpmLockfileVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct VersionVisitor;

        impl<'de> Visitor<'de> for VersionVisitor {
            type Value = PnpmLockfileVersion;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a pnpm lockfileVersion scalar")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(Some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(Some((v as f64).to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(Some((v as f64).to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(Some(v.to_string())))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmLockfileVersion(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PnpmLockfileVersion(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PnpmLockfileVersion(None))
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

struct PnpmDepVersion(Option<String>);

impl<'de> Deserialize<'de> for PnpmDepVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DepVersionVisitor;

        impl<'de> Visitor<'de> for DepVersionVisitor {
            type Value = PnpmDepVersion;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a pnpm dependency version string, number, or object")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion((!v.is_empty()).then(|| v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion((!v.is_empty()).then_some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(Some(v.to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(Some(v.to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(Some(v.to_string())))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "version" {
                        version = map.next_value::<PnpmScalarString>()?.0;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(PnpmDepVersion(version.filter(|v| !v.is_empty())))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmDepVersion(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PnpmDepVersion(None))
            }
        }

        deserializer.deserialize_any(DepVersionVisitor)
    }
}

struct PnpmScalarString(Option<String>);

impl<'de> Deserialize<'de> for PnpmScalarString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ScalarVisitor;

        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = PnpmScalarString;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML string or number")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(Some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(Some(v.to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(Some(v.to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(Some(v.to_string())))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(PnpmScalarString(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PnpmScalarString(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PnpmScalarString(None))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

#[derive(Deserialize)]
struct PnpmPackage {
    #[serde(default)]
    resolution: Option<PnpmResolution>,
    #[serde(default)]
    dependencies: HashMap<String, PnpmDepVersion>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, PnpmDepVersion>,
    #[serde(default)]
    dev: Option<bool>,
    #[serde(default)]
    optional: Option<bool>,
}

#[derive(Deserialize)]
struct PnpmResolution {
    integrity: Option<String>,
    tarball: Option<String>,
}

#[derive(Default, Deserialize)]
struct PnpmSnapshot {
    #[serde(default)]
    dependencies: HashMap<String, PnpmDepVersion>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, PnpmDepVersion>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a pnpm-lock.yaml file.
///
/// `version` is the lockfile major version detected by `detect`
/// (5, 6, or 9 are the significant ones).
pub fn parse(path: &Path, _version: u32) -> Result<Vec<MigratedPackage>, LpmError> {
    let content = read_lockfile_snapshot(path)?;
    parse_str(&content)
}

/// Parse pnpm lockfile contents from a string (for testing).
///
/// pnpm 12 writes a two-document YAML stream separated by `---` when
/// `packageManager` is set: document 1 holds package-manager boot dependencies
/// and the last non-empty document holds the project lockfile.
pub fn parse_str(content: &str) -> Result<Vec<MigratedPackage>, LpmError> {
    const MAX_YAML_DOCUMENTS: usize = 4;
    let mut selected: Option<PnpmLockfile> = None;
    let mut doc_count = 0usize;
    let mut cumulative_packages = 0usize;
    let mut cumulative_snapshots = 0usize;
    for document in serde_yaml::Deserializer::from_str(content) {
        doc_count += 1;
        if doc_count > MAX_YAML_DOCUMENTS {
            return Err(LpmError::Migrate(
                "failed to parse pnpm-lock.yaml: too many YAML documents".to_string(),
            ));
        }
        let parsed = Option::<PnpmLockfile>::deserialize(document)
            .map_err(|e| LpmError::Migrate(format!("failed to parse pnpm-lock.yaml: {e}")))?;
        let Some(lockfile) = parsed else {
            continue;
        };
        // v9 lockfiles mirror entries across `packages` and `snapshots`, so cap
        // each map independently rather than summing them together.
        cumulative_packages = cumulative_packages.saturating_add(lockfile.packages.len());
        cumulative_snapshots = cumulative_snapshots.saturating_add(lockfile.snapshots.len());
        enforce_package_limit(cumulative_packages)?;
        enforce_package_limit(cumulative_snapshots)?;
        // pnpm 12 prefixes a bootstrap document before the project lockfile whose
        // importers declare only `packageManagerDependencies` / `configDependencies`
        // (or top-level bootstrap sections without importers).
        let has_top_level_bootstrap = lockfile
            .package_manager_dependencies
            .as_ref()
            .is_some_and(|map| map.0)
            || lockfile
                .config_dependencies
                .as_ref()
                .is_some_and(|map| map.0);
        let is_bootstrap_doc = match &lockfile.importers {
            None => has_top_level_bootstrap,
            Some(importers) => {
                !importers.has_project_deps
                    && (importers.has_bootstrap_deps
                        || (importers.importer_count == 0 && has_top_level_bootstrap))
            }
        };
        if is_bootstrap_doc {
            continue;
        }
        if selected.is_some() {
            return Err(LpmError::Migrate(
                "failed to parse pnpm-lock.yaml: multiple project lockfile documents".to_string(),
            ));
        }
        selected = Some(lockfile);
    }
    let lockfile = selected.ok_or_else(|| {
        LpmError::Migrate("failed to parse pnpm-lock.yaml: empty lockfile".to_string())
    })?;
    let lockfile_version = lockfile.lockfile_version.ok_or_else(|| {
        LpmError::Migrate(
            "failed to parse pnpm-lock.yaml: missing field `lockfileVersion`".to_string(),
        )
    })?;

    let format = detect_format(&lockfile_version)?;
    enforce_package_limit(lockfile.packages.len())?;
    enforce_package_limit(lockfile.snapshots.len())?;

    let mut result = if format == PnpmFormat::V9 && !lockfile.snapshots.is_empty() {
        parse_v9_snapshots(&lockfile.packages, &lockfile.snapshots)
    } else {
        parse_package_rows(&lockfile.packages, format)
    };

    result.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.lockfile_key.cmp(&b.lockfile_key))
    });

    enforce_package_limit(result.len())?;
    Ok(result)
}

fn parse_package_rows(
    packages: &HashMap<String, PnpmPackage>,
    format: PnpmFormat,
) -> Vec<MigratedPackage> {
    let mut result = Vec::with_capacity(packages.len());

    for (key, pkg) in packages {
        // Skip workspace links and file references
        if let Some(ref res) = pkg.resolution
            && let Some(ref tarball) = res.tarball
            && (tarball.starts_with("link:") || tarball.starts_with("file:"))
        {
            continue;
        }

        let (name, version) = match format {
            PnpmFormat::V9 => parse_v9_key(key),
            PnpmFormat::V6 => parse_v6_key(key),
            PnpmFormat::V5 => parse_v5_key(key),
        };

        if name.is_empty() || version.is_empty() {
            tracing::debug!("skipping unparseable pnpm key: {key}");
            continue;
        }

        // Skip entries that look like local links (no version semver)
        if version.starts_with("link:") || version.starts_with("file:") {
            continue;
        }

        let resolved = pkg.resolution.as_ref().and_then(|r| r.tarball.clone());
        let integrity = pkg.resolution.as_ref().and_then(|r| r.integrity.clone());

        let mut dependencies = extract_deps(&pkg.dependencies, format);
        let optional_deps = extract_deps(&pkg.optional_dependencies, format);

        // Mark optional deps separately but include them in the dependency list
        // since pnpm resolves them into the lockfile when they apply
        dependencies.extend(optional_deps);

        let is_dev = pkg.dev.unwrap_or(false);
        let is_optional = pkg.optional.unwrap_or(false);

        let fetched_from = fetched_from_version(&version);
        result.push(MigratedPackage {
            lockfile_key: Some(key.clone()),
            name,
            version,
            resolved,
            integrity,
            dependencies,
            is_optional,
            is_dev,
            published_as: None,
            fetched_from,
        });
    }
    result
}

fn parse_v9_snapshots(
    packages: &HashMap<String, PnpmPackage>,
    snapshots: &HashMap<String, PnpmSnapshot>,
) -> Vec<MigratedPackage> {
    let mut result = Vec::with_capacity(snapshots.len());
    for (key, snapshot) in snapshots {
        let (name, version) = parse_v9_key(key);
        if name.is_empty()
            || version.is_empty()
            || version.starts_with("link:")
            || version.starts_with("file:")
        {
            tracing::debug!("skipping unparseable pnpm snapshot key: {key}");
            continue;
        }
        let metadata_key = format!("{name}@{version}");
        let metadata = packages.get(&metadata_key).or_else(|| packages.get(key));
        if metadata.is_some_and(package_uses_local_resolution) {
            continue;
        }
        let mut dependencies = extract_deps(&snapshot.dependencies, PnpmFormat::V9);
        dependencies.extend(extract_deps(
            &snapshot.optional_dependencies,
            PnpmFormat::V9,
        ));
        dependencies.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        dependencies.dedup();

        let fetched_from = fetched_from_version(&version);
        result.push(MigratedPackage {
            lockfile_key: Some(key.clone()),
            name,
            version,
            resolved: metadata
                .and_then(|package| package.resolution.as_ref())
                .and_then(|resolution| resolution.tarball.clone()),
            integrity: metadata
                .and_then(|package| package.resolution.as_ref())
                .and_then(|resolution| resolution.integrity.clone()),
            dependencies,
            is_optional: metadata
                .and_then(|package| package.optional)
                .unwrap_or(false),
            is_dev: metadata.and_then(|package| package.dev).unwrap_or(false),
            published_as: None,
            fetched_from,
        });
    }
    result
}

/// pnpm keys a package fetched from a tarball URL by that URL in place of
/// a version, and fetches it from there rather than from a registry.
fn fetched_from_version(version: &str) -> FetchedFrom {
    if version.starts_with("https://") || version.starts_with("http://") {
        FetchedFrom::DependencySpec
    } else {
        FetchedFrom::Registry
    }
}

fn package_uses_local_resolution(package: &PnpmPackage) -> bool {
    package
        .resolution
        .as_ref()
        .and_then(|resolution| resolution.tarball.as_deref())
        .is_some_and(|tarball| tarball.starts_with("link:") || tarball.starts_with("file:"))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum PnpmFormat {
    V9,
    V6,
    V5,
}

/// Determine lockfile format from the lockfileVersion value.
///
/// v9 uses `'9.0'` (string); v5/v6 use a number like `5.4` or `'5.4'`.
/// v9 also uses `name@version` keys; older uses `/name/version`.
fn detect_format(version_value: &PnpmLockfileVersion) -> Result<PnpmFormat, LpmError> {
    let version = version_value.0.as_deref().ok_or_else(|| {
        LpmError::Migrate("pnpm-lock.yaml has a nonnumeric lockfileVersion".to_string())
    })?;
    let major = version
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .ok_or_else(|| {
            LpmError::Migrate(format!(
                "pnpm-lock.yaml has an invalid lockfileVersion {version}"
            ))
        })?;
    match major {
        9 => Ok(PnpmFormat::V9),
        6 => Ok(PnpmFormat::V6),
        5 => Ok(PnpmFormat::V5),
        _ => Err(LpmError::Migrate(format!(
            "unsupported pnpm lockfile version {version}; supported major versions are 5, 6, and 9"
        ))),
    }
}

/// Parse v9 key: `name@version` or `@scope/name@version`.
///
/// Split at the `@` separating the package name from the version/URL so
/// scoped tarball URLs (e.g. `https://.../@scope/pkg.tgz`) stay intact.
fn parse_v9_key(key: &str) -> (String, String) {
    split_at_name_version_at(clean_pnpm_key(key))
}

/// Split a pnpm `<name>@<version>` (or `@scope/name@<version>`) key at the
/// `@` separating package name from version. Uses the first `@` at index > 0
/// so `@` inside tarball URLs or v6 `_peer@1.0.0` suffixes does not hijack the split.
fn split_at_name_version_at(s: &str) -> (String, String) {
    let at_pos = s
        .char_indices()
        .find(|&(i, c)| c == '@' && i > 0)
        .map(|(i, _)| i);
    match at_pos {
        Some(pos) => (s[..pos].to_string(), s[pos + 1..].to_string()),
        None => (s.to_string(), String::new()),
    }
}

/// Parse v6 key: `/name@version` or `/@scope/name@version`.
fn parse_v6_key(key: &str) -> (String, String) {
    let stripped = key.strip_prefix('/').unwrap_or(key);
    let without_parens = clean_pnpm_key(stripped);
    let (name, raw_ver) = split_at_name_version_at(without_parens);
    if raw_ver.is_empty() {
        return (name, raw_ver);
    }
    let version = raw_ver.split('_').next().unwrap_or(&raw_ver);
    (name, version.to_owned())
}

/// Parse v5/v6 key: `/name/version` or `/@scope/name/version`.
///
/// Strip leading `/`, then split at the last `/`.
fn parse_v5_key(key: &str) -> (String, String) {
    let stripped = key.strip_prefix('/').unwrap_or(key);

    // For scoped: `@scope/name/version` -> split at last `/`
    // For unscoped: `name/version` -> split at last `/`
    match stripped.rfind('/') {
        Some(pos) => {
            let name = &stripped[..pos];
            let version_part = &stripped[pos + 1..];
            // Version part may have extra qualifiers like `_peer@version`
            // or `peer+dep@version` — take only the semver prefix
            let version = version_part
                .find('_')
                .map_or(version_part, |i| &version_part[..i]);
            (name.to_string(), version.to_string())
        }
        None => (stripped.to_string(), String::new()),
    }
}

/// Strip parenthesized peer dependency suffix from pnpm v9 keys.
///
/// `"pkg@1.0.0(@scope/peer@2.0.0)"` → `"pkg@1.0.0"`
/// `"pkg@1.0.0"` → `"pkg@1.0.0"` (no-op)
///
/// Public so the `pnpm.patchedDependencies` translator can run
/// user-authored keys through the same cleaner the lockfile parser
/// uses, avoiding false-miss integrity lookups for v9-style keys that
/// happen to carry peer-suffix metadata.
pub fn clean_pnpm_key(key: &str) -> &str {
    key.split('(').next().unwrap_or(key)
}

/// Convert an exact pnpm lockfile instance key to its virtual-store
/// directory name without discarding peer-context identity.
pub fn virtual_store_directory_name(key: &str) -> Result<String, LpmError> {
    let raw = key.strip_prefix('/').unwrap_or(key);
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(LpmError::Migrate(format!(
            "pnpm lockfile contains an unsafe package instance key: {key}"
        )));
    }
    let last_segment = raw.rsplit('/').next().unwrap_or(raw);
    let version_prefix = last_segment.split('_').next().unwrap_or(last_segment);
    let normalized = if raw.contains('/') && !version_prefix.contains('@') {
        let split = raw.rfind('/').ok_or_else(|| {
            LpmError::Migrate(format!("invalid pnpm package instance key: {key}"))
        })?;
        format!("{}@{}", &raw[..split], &raw[split + 1..])
    } else {
        raw.to_string()
    };
    let directory = normalized
        .replace('/', "+")
        .replace('(', "_")
        .replace(')', "");
    if directory.is_empty() || directory == "." || directory == ".." || directory.contains('/') {
        return Err(LpmError::Migrate(format!(
            "pnpm lockfile contains an unsafe package instance key: {key}"
        )));
    }
    Ok(directory)
}

fn is_non_registry_spec_or_url(value: &str) -> bool {
    value.contains("://")
        || value.starts_with("link:")
        || value.starts_with("file:")
        || value.starts_with("workspace:")
        || value.starts_with("git+")
        || value.starts_with("github:")
        || value.starts_with("git:")
}

/// Strip peer-dependency and patch-hash suffixes from a pnpm dependency value,
/// preserving local alias slot names via `"npm:<real>@<ver>"` when aliased.
fn clean_pnpm_dep_entry(dep_name: &str, raw_version: &str, format: PnpmFormat) -> (String, String) {
    let trimmed_raw = raw_version.trim();
    if trimmed_raw.starts_with("link:")
        || trimmed_raw.starts_with("file:")
        || trimmed_raw.starts_with("workspace:")
    {
        return (dep_name.to_owned(), trimmed_raw.to_owned());
    }
    // Strip trailing pnpm parenthesized peer suffix even on tarball URLs
    // (e.g. `https://example.com/pkg.tgz(react@19.0.0)`).
    let without_parens = clean_pnpm_key(trimmed_raw).trim();
    if without_parens.is_empty() {
        return (dep_name.to_owned(), String::new());
    }
    if is_non_registry_spec_or_url(without_parens) {
        // Handle aliased URL specs like `pkg@https://...` without splitting on URL `@`.
        if let Some(proto_idx) = without_parens.find("://") {
            let prefix = &without_parens[..proto_idx];
            if let Some(at_pos) = prefix
                .char_indices()
                .rev()
                .find(|&(i, c)| c == '@' && i > 0)
                .map(|(i, _)| i)
            {
                let real_name = &without_parens[..at_pos];
                let url_ver = &without_parens[at_pos + 1..];
                if !real_name.is_empty() && !url_ver.is_empty() && real_name != dep_name {
                    return (dep_name.to_owned(), format!("npm:{real_name}@{url_ver}"));
                }
                return (dep_name.to_owned(), url_ver.to_owned());
            }
        }
        return (dep_name.to_owned(), without_parens.to_owned());
    }

    // pnpm encodes aliased dependencies as `<real-name>@<version>(...)` or `/<real-name>@<version>`.
    if without_parens.starts_with('/') {
        let (real_name, real_ver) = match format {
            PnpmFormat::V5 => parse_v5_key(without_parens),
            PnpmFormat::V6 => parse_v6_key(without_parens),
            PnpmFormat::V9 => {
                parse_v9_key(without_parens.strip_prefix('/').unwrap_or(without_parens))
            }
        };
        if !real_name.is_empty() && !real_ver.is_empty() {
            if real_name != dep_name {
                return (dep_name.to_owned(), format!("npm:{real_name}@{real_ver}"));
            }
            return (dep_name.to_owned(), real_ver);
        }
    }

    // Check for `<real-name>@<version>` alias (split at first `@` > 0 BEFORE
    // stripping v5/v6 `_` suffixes so package names with `_` like `string_decoder`
    // or `lodash_es` are preserved AND v6 `_peer@1.0.0` suffixes stay in the version).
    // pnpm v5 never writes bare `<name>@<version>` aliases (it uses `/<name>/<ver>`),
    // and non-package paths like `github.com/owner/repo/abc123_react@17.0.2` must not
    // be mistaken for an npm alias.
    let (maybe_real_name, raw_ver_part) = if format != PnpmFormat::V5
        && let Some(at_pos) = without_parens
            .char_indices()
            .find(|&(i, c)| c == '@' && i > 0)
            .map(|(i, _)| i)
    {
        let candidate_name = &without_parens[..at_pos];
        let candidate_ver = &without_parens[at_pos + 1..];
        let looks_like_v6_version_prefix = candidate_name
            .split('_')
            .next()
            .is_some_and(|prefix| lpm_semver::Version::parse(prefix).is_ok());
        if is_valid_npm_package_name(candidate_name)
            && !candidate_ver.is_empty()
            && !looks_like_v6_version_prefix
        {
            (Some(candidate_name), candidate_ver)
        } else {
            (None, without_parens)
        }
    } else {
        (None, without_parens)
    };

    let cleaned_ver = match format {
        PnpmFormat::V5 | PnpmFormat::V6 => strip_v5_v6_peer_suffix(raw_ver_part),
        PnpmFormat::V9 => raw_ver_part,
    }
    .trim();

    if let Some(real_name) = maybe_real_name
        && real_name != dep_name
    {
        return (
            dep_name.to_owned(),
            format!("npm:{real_name}@{cleaned_ver}"),
        );
    }
    (dep_name.to_owned(), cleaned_ver.to_owned())
}

fn is_valid_npm_package_name(name: &str) -> bool {
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !pkg.contains('/')
            && scope != "."
            && scope != ".."
            && pkg != "."
            && pkg != ".."
    } else {
        !name.contains('/') && name != "." && name != ".."
    }
}

fn strip_v5_v6_peer_suffix(raw: &str) -> &str {
    if let Some(first_under) = raw.find('_')
        && lpm_semver::Version::parse(&raw[..first_under]).is_ok()
    {
        return &raw[..first_under];
    }
    let segment_start = raw.rfind('/').map_or(0, |idx| idx + 1);
    match raw[segment_start..].find('_') {
        Some(offset) => &raw[..segment_start + offset],
        None => raw,
    }
}

/// Extract dependency pairs from a pnpm dependency map.
///
/// Values can be bare version strings (`"1.3.8"`), peer-suffixed strings
/// (`"1.3.8(react@19.0.0)"`), or objects (`{version: "1.3.8", ...}`). Numbers
/// are also coerced to strings since YAML may parse `1.0` as a float.
fn extract_deps(
    deps: &HashMap<String, PnpmDepVersion>,
    format: PnpmFormat,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(deps.len());
    for (name, val) in deps {
        if let Some(version) = val.0.as_deref()
            && !version.is_empty()
        {
            let (dep_name, cleaned_version) = clean_pnpm_dep_entry(name, version, format);
            if !cleaned_version.is_empty() {
                out.push((dep_name, cleaned_version));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_v9_package_keyed_by_a_tarball_url_was_fetched_from_that_url() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  xlsx@https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz:
    resolution: {tarball: https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz}
    version: 0.20.3
  ms@2.1.3:
    resolution: {integrity: sha512-ms}
"#;
        let packages = parse_str(yaml).unwrap();
        let fetched_from = |name: &str| {
            packages
                .iter()
                .find(|package| package.name == name)
                .unwrap()
                .fetched_from
        };
        assert_eq!(fetched_from("xlsx"), FetchedFrom::DependencySpec);
        assert_eq!(fetched_from("ms"), FetchedFrom::Registry);
    }

    #[test]
    fn parse_v9_simple() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  express@4.22.1:
    resolution: {integrity: sha512-abc123}
    engines: {node: '>= 0.10.0'}
  accepts@1.3.8:
    resolution: {integrity: sha512-xyz789}
    engines: {node: '>= 0.6'}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 2);

        let accepts = packages.iter().find(|p| p.name == "accepts").unwrap();
        assert_eq!(accepts.version, "1.3.8");

        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.version, "4.22.1");
    }

    #[test]
    fn parse_v6_format() {
        let yaml = r#"
lockfileVersion: 5.4

packages:
  /accepts/1.3.8:
    resolution: {integrity: sha512-abc}
    dev: false
  /express/4.22.1:
    resolution: {integrity: sha512-def}
    dev: false
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 2);

        let accepts = packages.iter().find(|p| p.name == "accepts").unwrap();
        assert_eq!(accepts.version, "1.3.8");
        assert_eq!(accepts.integrity.as_deref(), Some("sha512-abc"));
    }

    #[test]
    fn parse_v6_at_delimited_keys_with_peer_contexts() {
        let yaml = r#"
lockfileVersion: '6.0'

packages:
  /accepts@1.3.8:
    resolution: {integrity: sha512-accepts}
  /@babel/core@7.24.0:
    resolution: {integrity: sha512-babel}
  /consumer@1.0.0_peer@2.0.0:
    resolution: {integrity: sha512-consumer}
"#;

        let packages = parse_str(yaml).unwrap();

        assert_eq!(packages.len(), 3);
        assert!(
            packages
                .iter()
                .any(|package| { package.name == "accepts" && package.version == "1.3.8" })
        );
        assert!(
            packages
                .iter()
                .any(|package| { package.name == "@babel/core" && package.version == "7.24.0" })
        );
        assert!(
            packages
                .iter()
                .any(|package| { package.name == "consumer" && package.version == "1.0.0" })
        );
    }

    #[test]
    fn parse_v9_uses_snapshot_instances_and_edges() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  consumer@1.0.0:
    resolution: {integrity: sha512-consumer}
  left@1.0.0:
    resolution: {integrity: sha512-left}
  right@2.0.0:
    resolution: {integrity: sha512-right}

snapshots:
  consumer@1.0.0(left@1.0.0):
    dependencies:
      left: 1.0.0
  consumer@1.0.0(right@2.0.0):
    dependencies:
      right: 2.0.0
  left@1.0.0: {}
  right@2.0.0: {}
"#;

        let packages = parse_str(yaml).unwrap();
        let consumers: Vec<_> = packages
            .iter()
            .filter(|package| package.name == "consumer")
            .collect();

        assert_eq!(consumers.len(), 2);
        assert!(consumers.iter().any(|package| {
            package.dependencies == vec![("left".to_string(), "1.0.0".to_string())]
        }));
        assert!(consumers.iter().any(|package| {
            package.dependencies == vec![("right".to_string(), "2.0.0".to_string())]
        }));
    }

    #[test]
    fn parse_scoped_packages() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-scoped}
  '@types/node@20.11.0':
    resolution: {integrity: sha512-types}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 2);

        let babel = packages.iter().find(|p| p.name == "@babel/core").unwrap();
        assert_eq!(babel.version, "7.24.0");

        let types = packages.iter().find(|p| p.name == "@types/node").unwrap();
        assert_eq!(types.version, "20.11.0");
    }

    #[test]
    fn parse_scoped_packages_v5() {
        let yaml = r#"
lockfileVersion: 5.4

packages:
  /@babel/core/7.24.0:
    resolution: {integrity: sha512-scoped-v5}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 1);

        let babel = packages.iter().find(|p| p.name == "@babel/core").unwrap();
        assert_eq!(babel.version, "7.24.0");
        assert_eq!(babel.integrity.as_deref(), Some("sha512-scoped-v5"));
    }

    #[test]
    fn parse_with_dependencies() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  express@4.22.1:
    resolution: {integrity: sha512-expr}
    dependencies:
      accepts: 1.3.8
      body-parser: 1.20.3
  accepts@1.3.8:
    resolution: {integrity: sha512-acc}
    dependencies:
      mime-types: 2.1.35
"#;
        let packages = parse_str(yaml).unwrap();
        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 2);
        assert!(
            express
                .dependencies
                .iter()
                .any(|(n, v)| n == "accepts" && v == "1.3.8")
        );
        assert!(
            express
                .dependencies
                .iter()
                .any(|(n, v)| n == "body-parser" && v == "1.20.3")
        );
    }

    #[test]
    fn parse_optional_deps() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  fsevents@2.3.3:
    resolution: {integrity: sha512-fs}
    optional: true
    optionalDependencies:
      node-gyp: 10.0.0
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 1);
        let fse = &packages[0];
        assert_eq!(fse.name, "fsevents");
        assert!(fse.is_optional);
        assert_eq!(fse.dependencies.len(), 1);
        assert_eq!(
            fse.dependencies[0],
            ("node-gyp".to_string(), "10.0.0".to_string())
        );
    }

    #[test]
    fn parse_preserves_integrity() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  lodash@4.17.21:
    resolution:
      integrity: sha512-WfBlB7LvfL52ngazidRbNuGGJMJQR/8dGX+MNwfn8TCoFGNEk3DYPfoGlbMXSCeGeKOPmiJHGCfReHMy6KDGQ==
      tarball: https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz
"#;
        let packages = parse_str(yaml).unwrap();
        let lodash = &packages[0];
        assert!(lodash.integrity.as_ref().unwrap().starts_with("sha512-"));
        assert_eq!(
            lodash.resolved.as_deref(),
            Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
        );
    }

    #[test]
    fn parse_dev_flag() {
        let yaml = r#"
lockfileVersion: 5.4

packages:
  /eslint/8.57.0:
    resolution: {integrity: sha512-lint}
    dev: true
  /express/4.22.1:
    resolution: {integrity: sha512-expr}
    dev: false
"#;
        let packages = parse_str(yaml).unwrap();
        let eslint = packages.iter().find(|p| p.name == "eslint").unwrap();
        assert!(eslint.is_dev);

        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert!(!express.is_dev);
    }

    #[test]
    fn parse_empty_packages() {
        let yaml = r#"
lockfileVersion: '9.0'

packages: {}
"#;
        let packages = parse_str(yaml).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn parse_no_packages_section() {
        let yaml = r#"
lockfileVersion: '9.0'
"#;
        let packages = parse_str(yaml).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn parse_real_world_small() {
        let yaml = r#"
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:
  .:
    dependencies:
      express:
        specifier: ^4.22.0
        version: 4.22.1
    devDependencies:
      typescript:
        specifier: ^5.0.0
        version: 5.4.2

packages:
  accepts@1.3.8:
    resolution: {integrity: sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw==}
    engines: {node: '>= 0.6'}

  body-parser@1.20.3:
    resolution: {integrity: sha512-body}
    dependencies:
      bytes: 3.1.2

  bytes@3.1.2:
    resolution: {integrity: sha512-bytes}

  express@4.22.1:
    resolution: {integrity: sha512-express}
    dependencies:
      accepts: 1.3.8
      body-parser: 1.20.3
    engines: {node: '>= 0.10.0'}

  mime-types@2.1.35:
    resolution: {integrity: sha512-mime}

  typescript@5.4.2:
    resolution: {integrity: sha512-ts}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 6);

        // Verify dependency chain
        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 2);

        let body = packages.iter().find(|p| p.name == "body-parser").unwrap();
        assert_eq!(body.dependencies.len(), 1);
        assert_eq!(body.dependencies[0].0, "bytes");
    }

    #[test]
    fn parse_v5_key_with_peer_suffix() {
        // v5/v6 sometimes appends peer info after underscore
        let (name, version) = parse_v5_key("/postcss/8.4.38_postcss@8.4.38");
        assert_eq!(name, "postcss");
        assert_eq!(version, "8.4.38");
    }

    #[test]
    fn split_at_name_version_at_regular() {
        let (name, ver) = split_at_name_version_at("express@4.22.1");
        assert_eq!(name, "express");
        assert_eq!(ver, "4.22.1");
    }

    #[test]
    fn split_at_name_version_at_scoped() {
        let (name, ver) = split_at_name_version_at("@babel/core@7.24.0");
        assert_eq!(name, "@babel/core");
        assert_eq!(ver, "7.24.0");
    }

    #[test]
    fn parse_v9_scoped_tarball_url_keys_match_normalized_dependency_edges() {
        let (name, ver) = parse_v9_key(
            "@scope/pkg@https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz(react@19.0.0)",
        );
        assert_eq!(name, "@scope/pkg");
        assert_eq!(ver, "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz");

        let yaml = r#"
lockfileVersion: '9.0'
packages:
  '@scope/pkg@https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz':
    resolution: {integrity: sha512-scoped, tarball: https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz}
  app@1.0.0:
    resolution: {integrity: sha512-app}
snapshots:
  '@scope/pkg@https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz(react@19.0.0)': {}
  app@1.0.0:
    dependencies:
      '@scope/pkg': https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz(react@19.0.0)
      my-alias: '@scope/pkg@https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz(react@19.0.0)'
"#;
        let packages = parse_str(yaml).unwrap();
        let scoped = packages.iter().find(|p| p.name == "@scope/pkg").unwrap();
        assert_eq!(
            scoped.version,
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"
        );
        assert_eq!(
            scoped.resolved.as_deref(),
            Some("https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz")
        );
        assert_eq!(scoped.fetched_from, FetchedFrom::DependencySpec);

        let (lockfile, skipped) = crate::normalize::to_lockfile(packages).unwrap();
        assert!(skipped.is_empty());
        let locked_scoped = lockfile
            .packages
            .iter()
            .find(|p| p.name == "@scope/pkg")
            .unwrap();
        let locked_app = lockfile.packages.iter().find(|p| p.name == "app").unwrap();
        assert!(
            locked_app
                .dependencies
                .contains(&format!("{}@{}", locked_scoped.name, locked_scoped.version))
        );
        assert!(
            locked_app
                .dependencies
                .contains(&format!("my-alias@{}", locked_scoped.version))
        );
        assert_eq!(
            locked_app.alias_dependencies,
            vec![["my-alias".to_string(), "@scope/pkg".to_string()]]
        );
    }

    #[test]
    fn detect_format_v9() {
        assert_eq!(
            detect_format(&PnpmLockfileVersion(Some("9.0".to_string()))).unwrap(),
            PnpmFormat::V9
        );
    }

    #[test]
    fn detect_format_v5() {
        let val: PnpmLockfileVersion = serde_yaml::from_str("5.4").unwrap();
        assert_eq!(detect_format(&val).unwrap(), PnpmFormat::V5);
    }

    #[test]
    fn extract_deps_number_coercion() {
        // YAML parses bare `1` as a number
        let map: HashMap<String, PnpmDepVersion> = serde_yaml::from_str("some-dep: 1\n").unwrap();
        let deps = extract_deps(&map, PnpmFormat::V9);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].0, "some-dep");
        assert_eq!(deps[0].1, "1");
    }

    #[test]
    fn clean_pnpm_key_strips_peer_dep_parentheses() {
        // Peer dep qualifiers in v9 keys
        assert_eq!(
            clean_pnpm_key("express@4.22.1(supports-color@9.4.0)"),
            "express@4.22.1"
        );
        assert_eq!(
            clean_pnpm_key("@scope/pkg@1.0.0(@scope/peer@2.0.0)"),
            "@scope/pkg@1.0.0"
        );
        assert_eq!(clean_pnpm_key("express@4.22.1"), "express@4.22.1");
    }

    #[test]
    fn parse_v9_with_peer_dep_in_key() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  express@4.22.1(supports-color@9.4.0):
    resolution: {integrity: sha512-expr}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "express");
        assert_eq!(packages[0].version, "4.22.1");
    }

    #[test]
    fn extract_deps_object_form() {
        let yaml_str = r#"
some-dep:
  version: "2.1.0"
  optional: true
"#;
        let map: HashMap<String, PnpmDepVersion> = serde_yaml::from_str(yaml_str).unwrap();
        let deps = extract_deps(&map, PnpmFormat::V9);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0], ("some-dep".to_string(), "2.1.0".to_string()));
    }

    #[test]
    fn parse_rejects_unsupported_future_lockfile_version() {
        let error = parse_str(
            r#"
lockfileVersion: '10.0'
packages:
  future@1.0.0:
    resolution: {integrity: sha512-future}
"#,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("unsupported pnpm lockfile version")
        );
    }

    #[test]
    fn package_map_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(crate::MAX_PACKAGES * 14);
        lockfile.push_str("lockfileVersion: '9.0'\npackages:\n");
        for index in 0..crate::MAX_PACKAGES {
            writeln!(lockfile, "  p{index}: {{}}").unwrap();
        }
        lockfile.push_str("  overflow: [\n");

        let error = parse_str(&lockfile).unwrap_err();

        assert!(error.to_string().contains("package map exceeds"));
    }

    #[test]
    fn parse_v9_strips_peer_and_patch_suffixes_from_snapshot_dependency_versions() {
        let yaml = r#"
lockfileVersion: '9.0'

packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-app}
  styled@1.1.7:
    resolution: {integrity: sha512-styled}
  patched@2.1.1:
    resolution: {integrity: sha512-patched}
  real-wrap@7.0.0:
    resolution: {integrity: sha512-wrap}

snapshots:
  app-lib@1.0.0(react@19.3.1):
    dependencies:
      styled: 1.1.7(react@19.3.1)
      patched: 2.1.1(patch_hash=abc123def)
      wrap-alias: real-wrap@7.0.0(react@19.3.1)
  styled@1.1.7(react@19.3.1): {}
  patched@2.1.1(patch_hash=abc123def): {}
  real-wrap@7.0.0(react@19.3.1): {}
"#;
        let packages = parse_str(yaml).unwrap();
        let app = packages.iter().find(|p| p.name == "app-lib").unwrap();
        assert_eq!(
            app.dependencies,
            vec![
                ("patched".to_string(), "2.1.1".to_string()),
                ("styled".to_string(), "1.1.7".to_string()),
                ("wrap-alias".to_string(), "npm:real-wrap@7.0.0".to_string()),
            ]
        );
        let (lockfile, _) = crate::normalize::to_lockfile(packages).unwrap();
        let locked_app = lockfile
            .packages
            .iter()
            .find(|p| p.name == "app-lib")
            .unwrap();
        assert!(
            locked_app
                .dependencies
                .contains(&"wrap-alias@7.0.0".to_string())
        );
        assert_eq!(
            locked_app.alias_dependencies,
            vec![["wrap-alias".to_string(), "real-wrap".to_string()]]
        );
    }

    #[test]
    fn parse_v6_preserves_underscores_in_package_names_and_strips_tarball_peer_suffixes() {
        let yaml = r#"
lockfileVersion: '6.0'
packages:
  /app@1.0.0:
    resolution: {integrity: sha512-app}
    dependencies:
      string_decoder: 1.3.0_peer@1.0.0
      cjs-width: string_width@4.2.3_peer@1.0.0
      remote-dep: https://example.com/pkg.tgz(react@19.0.0)
  /string_decoder@1.3.0_peer@1.0.0:
    resolution: {integrity: sha512-sd}
  /string_width@4.2.3_peer@1.0.0:
    resolution: {integrity: sha512-sw}
"#;
        let packages = parse_str(yaml).unwrap();
        assert!(
            packages
                .iter()
                .any(|p| p.name == "string_decoder" && p.version == "1.3.0")
        );
        assert!(
            packages
                .iter()
                .any(|p| p.name == "string_width" && p.version == "4.2.3")
        );
        let app = packages.iter().find(|p| p.name == "app").unwrap();
        assert!(
            app.dependencies
                .contains(&("string_decoder".into(), "1.3.0".into()))
        );
        assert!(
            app.dependencies
                .contains(&("cjs-width".into(), "npm:string_width@4.2.3".into()))
        );
        assert!(
            app.dependencies
                .contains(&("remote-dep".into(), "https://example.com/pkg.tgz".into()))
        );
    }

    #[test]
    fn parse_two_document_pnpm_12_lockfile_selects_project_document() {
        let yaml = r#"
lockfileVersion: '9.0'
packageManagerDependencies:
  pnpm:
    specifier: 12.0.0
    version: 12.0.0
packages:
  '@pnpm/exe@12.0.0':
    resolution: {integrity: sha512-pnpm-exe}
---
lockfileVersion: '9.0'
packages:
  ms@2.1.3:
    resolution: {integrity: sha512-ms}
snapshots:
  ms@2.1.3: {}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "ms");
        assert_eq!(packages[0].version, "2.1.3");
    }

    #[test]
    fn parse_rejects_bootstrap_only_or_multiple_project_lockfile_documents() {
        let bootstrap_only = r#"
lockfileVersion: '9.0'
packageManagerDependencies:
  pnpm:
    specifier: 12.0.0
    version: 12.0.0
packages:
  '@pnpm/exe@12.0.0':
    resolution: {integrity: sha512-pnpm-exe}
"#;
        assert!(parse_str(bootstrap_only).is_err());

        let two_projects = r#"
lockfileVersion: '9.0'
packages:
  a@1.0.0:
    resolution: {integrity: sha512-a}
---
lockfileVersion: '9.0'
packages:
  b@1.0.0:
    resolution: {integrity: sha512-b}
"#;
        assert!(parse_str(two_projects).is_err());
    }

    #[test]
    fn parse_real_pnpm_12_multi_document_lockfile_with_importers_bootstrap_selects_project() {
        let yaml = r#"
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0
        version: 12.0.0
    configDependencies:
      my-config:
        specifier: 1.0.0
        version: 1.0.0
packages:
  '@pnpm/exe@12.0.0':
    resolution: {integrity: sha512-pnpm-exe}
snapshots:
  '@pnpm/exe@12.0.0': {}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ms:
        specifier: ^2.1.3
        version: 2.1.3
packages:
  ms@2.1.3:
    resolution: {integrity: sha512-ms}
snapshots:
  ms@2.1.3: {}
"#;
        let packages = parse_str(yaml).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "ms");
        assert_eq!(packages[0].version, "2.1.3");

        let bootstrap_only = r#"
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0
        version: 12.0.0
packages:
  '@pnpm/exe@12.0.0':
    resolution: {integrity: sha512-pnpm-exe}
"#;
        assert!(parse_str(bootstrap_only).is_err());

        let single_doc_with_both = r#"
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      my-config:
        specifier: 1.0.0
        version: 1.0.0
    dependencies:
      ms:
        specifier: ^2.1.3
        version: 2.1.3
packages:
  ms@2.1.3:
    resolution: {integrity: sha512-ms}
snapshots:
  ms@2.1.3: {}
"#;
        let packages = parse_str(single_doc_with_both).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "ms");
    }

    #[test]
    fn parse_v9_does_not_double_count_packages_and_snapshots_against_package_limit() {
        use std::fmt::Write as _;

        let half_plus_one = crate::MAX_PACKAGES / 2 + 1;
        let mut lockfile = String::with_capacity(half_plus_one * 32);
        lockfile.push_str("lockfileVersion: '9.0'\npackages:\n");
        for index in 0..half_plus_one {
            writeln!(lockfile, "  p{index}@1.0.0: {{}}").unwrap();
        }
        lockfile.push_str("snapshots:\n");
        for index in 0..half_plus_one {
            writeln!(lockfile, "  p{index}@1.0.0: {{}}").unwrap();
        }

        let packages = parse_str(&lockfile).unwrap();
        assert_eq!(packages.len(), half_plus_one);
    }

    #[test]
    fn parse_v5_non_semver_dependency_with_peer_suffix_does_not_become_npm_alias() {
        let yaml = r#"
lockfileVersion: 5.4

packages:
  /app/1.0.0:
    resolution: {integrity: sha512-app}
    dependencies:
      git-dep: github.com/owner/repo/abc123_react@17.0.2
      org-git-dep: github.com/my_org/my_repo/deadbeef_react@17.0.2
      aliased-pkg: /real-pkg/2.0.0_react@17.0.2
"#;
        let packages = parse_str(yaml).unwrap();
        let app = packages.iter().find(|p| p.name == "app").unwrap();
        assert!(
            app.dependencies.contains(&(
                "git-dep".to_string(),
                "github.com/owner/repo/abc123".to_string()
            )),
            "unexpected deps: {:?}",
            app.dependencies
        );
        assert!(
            app.dependencies.contains(&(
                "org-git-dep".to_string(),
                "github.com/my_org/my_repo/deadbeef".to_string()
            )),
            "unexpected deps: {:?}",
            app.dependencies
        );
        assert!(
            app.dependencies
                .contains(&("aliased-pkg".to_string(), "npm:real-pkg@2.0.0".to_string())),
            "unexpected deps: {:?}",
            app.dependencies
        );
        assert!(
            !app.dependencies
                .iter()
                .any(|(name, ver)| name == "git-dep" && ver.starts_with("npm:")),
            "v5 git dep must not become an npm alias: {:?}",
            app.dependencies
        );
    }
}
