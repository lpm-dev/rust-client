//! Yarn lockfile parser.
//!
//! Yarn v1 uses a custom format (not YAML, not JSON). Yarn Berry (v2+)
//! uses a YAML mapping keyed by descriptors. Both paths normalize into
//! `YarnEntry`, then use the same two-pass approach:
//! 1. Parse all entries with their specifiers, version, resolved source, integrity, and dependency ranges.
//! 2. Build a specifier→version map, then resolve each dependency range to an exact version.

use crate::{
    FetchedFrom, MAX_PACKAGES, MigratedPackage, enforce_package_limit, read_lockfile_snapshot,
};
use lpm_common::LpmError;
use serde::Deserialize;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

pub fn parse(path: &Path, _project_dir: &Path) -> Result<Vec<MigratedPackage>, LpmError> {
    let content = read_lockfile_snapshot(path)?;
    parse_str(&content)
}

/// One decoded Yarn lockfile snapshot including direct per-importer pins.
#[derive(Debug)]
pub struct ParsedYarnLockfile {
    pub packages: Vec<MigratedPackage>,
    pub direct_pins: crate::DirectImporterPins,
    pub is_berry: bool,
}

pub fn parse_str(content: &str) -> Result<Vec<MigratedPackage>, LpmError> {
    let packages = if is_berry_lockfile(content) {
        parse_berry_str(content)?
    } else {
        parse_v1_str(content)?
    };

    enforce_package_limit(packages.len())?;
    Ok(packages)
}

/// Single-pass bounded parser for Yarn v1 and Berry lockfiles returning both
/// migrated packages and direct per-importer version pins keyed by local
/// dependency name (including nested Berry workspace members).
pub fn parse_str_with_pins(
    content: &str,
    project_dir: &Path,
) -> Result<ParsedYarnLockfile, LpmError> {
    let is_berry = is_berry_lockfile(content);
    let entries = if is_berry {
        let BerryLockfile(entries) = serde_yaml::from_str::<BerryLockfile>(content)
            .map_err(|e| LpmError::Migrate(format!("failed to parse Yarn Berry lockfile: {e}")))?;
        entries
    } else {
        parse_entries(content)?
    };

    let direct_pins = extract_pins_from_entries(&entries, project_dir, is_berry);
    let packages = resolve_entries(entries);
    enforce_package_limit(packages.len())?;
    Ok(ParsedYarnLockfile {
        packages,
        direct_pins,
        is_berry,
    })
}

/// Extract direct per-importer locked semver versions by matching each manifest's
/// declared dependency specs against the Yarn lockfile entries.
pub fn extract_direct_pins(content: &str, project_dir: &Path) -> crate::DirectImporterPins {
    parse_str_with_pins(content, project_dir)
        .map(|parsed| parsed.direct_pins)
        .unwrap_or_default()
}

fn extract_pins_from_entries(
    entries: &[YarnEntry],
    project_dir: &Path,
    include_nested_workspaces: bool,
) -> crate::DirectImporterPins {
    let mut spec_map: HashMap<String, String> = HashMap::with_capacity(entries.len() * 2);
    for entry in entries {
        if lpm_semver::Version::parse(&entry.version).is_err() {
            continue;
        }
        for spec in &entry.specifiers {
            spec_map.insert(spec.clone(), entry.version.clone());
            if let Some((name, range)) = split_specifier(spec) {
                if let Some(stripped) = range.strip_prefix("npm:") {
                    spec_map
                        .entry(format!("{name}@{stripped}"))
                        .or_insert_with(|| entry.version.clone());
                } else {
                    spec_map
                        .entry(format!("{name}@npm:{range}"))
                        .or_insert_with(|| entry.version.clone());
                }
            }
        }
    }

    let is_safe_nested_glob = |raw: &str| -> bool {
        let body = raw.strip_prefix('!').unwrap_or(raw).trim();
        if body.is_empty() || body.starts_with('/') || body.starts_with('\\') {
            return false;
        }
        let bytes = body.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
        !body.split(['/', '\\']).any(|seg| seg == "..")
    };

    let mut manifests: Vec<(String, std::path::PathBuf)> =
        vec![(".".to_owned(), project_dir.to_path_buf())];
    let mut visited = std::collections::BTreeSet::from([project_dir.to_path_buf()]);
    let mut queue: std::collections::VecDeque<(std::path::PathBuf, Vec<String>)> =
        std::collections::VecDeque::new();
    let mut root_exclusions: Vec<String> = Vec::new();
    if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir)
        && workspace.root == project_dir
    {
        root_exclusions =
            lpm_workspace::workspace_root_exclusion_globs(project_dir, &workspace.root_package);
        for member in workspace.members {
            if visited.insert(member.path.clone()) {
                if let Ok(rel) = member.path.strip_prefix(project_dir) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if !rel_str.is_empty() && rel_str != "." {
                        manifests.push((rel_str, member.path.clone()));
                    }
                }
                if include_nested_workspaces
                    && let Some(nested_ws) = member.package.workspaces.as_ref()
                {
                    let safe_globs: Vec<String> = nested_ws
                        .patterns()
                        .iter()
                        .map(|p| p.trim())
                        .filter(|p| is_safe_nested_glob(p))
                        .map(str::to_owned)
                        .collect();
                    if !safe_globs.is_empty() {
                        queue.push_back((member.path, safe_globs));
                    }
                }
            }
        }
    }
    while let Some((member_dir, safe_globs)) = queue.pop_front() {
        let Ok(rel_member) = member_dir.strip_prefix(project_dir) else {
            continue;
        };
        let rel_prefix = rel_member.to_string_lossy().replace('\\', "/");
        if rel_prefix.is_empty() || rel_prefix == "." {
            continue;
        }
        let mut discovery_globs: Vec<String> = safe_globs
            .iter()
            .map(|pat| {
                if let Some(negated) = pat.strip_prefix('!') {
                    let clean = negated.trim_start_matches("./").replace('\\', "/");
                    format!("!{rel_prefix}/{clean}")
                } else {
                    let clean = pat.trim_start_matches("./").replace('\\', "/");
                    format!("{rel_prefix}/{clean}")
                }
            })
            .collect();
        discovery_globs.extend(root_exclusions.iter().cloned());
        if let Ok(sub_members) =
            lpm_workspace::discover_members_for_globs(project_dir, &discovery_globs)
        {
            for sub_member in sub_members {
                if visited.insert(sub_member.path.clone()) {
                    if let Ok(rel) = sub_member.path.strip_prefix(project_dir) {
                        let rel_str = rel.to_string_lossy().replace('\\', "/");
                        if !rel_str.is_empty() && rel_str != "." {
                            manifests.push((rel_str, sub_member.path.clone()));
                        }
                    }
                    if let Some(nested_ws) = sub_member.package.workspaces.as_ref() {
                        let child_globs: Vec<String> = nested_ws
                            .patterns()
                            .iter()
                            .map(|p| p.trim())
                            .filter(|p| is_safe_nested_glob(p))
                            .map(str::to_owned)
                            .collect();
                        if !child_globs.is_empty() {
                            queue.push_back((sub_member.path, child_globs));
                        }
                    }
                }
            }
        }
    }

    let mut pins = crate::DirectImporterPins::new();
    let mut buf = String::new();
    for (importer, dir) in manifests {
        let Ok(raw) = lpm_common::read_text_file_capped(
            &dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            continue;
        };
        let Ok(json) =
            serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
        else {
            continue;
        };
        let mut imp_pins = std::collections::BTreeMap::new();
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
            let Some(dep_map) = json.get(section).and_then(serde_json::Value::as_object) else {
                continue;
            };
            for (dep_name, spec_val) in dep_map {
                let Some(range) = spec_val.as_str() else {
                    continue;
                };
                buf.clear();
                buf.push_str(dep_name);
                buf.push('@');
                buf.push_str(range);
                let found = spec_map.get(&buf).or_else(|| {
                    buf.clear();
                    buf.push_str(dep_name);
                    buf.push_str("@npm:");
                    buf.push_str(range);
                    spec_map.get(&buf)
                });
                if let Some(version) = found {
                    imp_pins.insert(dep_name.clone(), version.clone());
                }
            }
        }
        if !imp_pins.is_empty() {
            pins.insert(importer, imp_pins);
        }
    }
    pins
}

fn parse_v1_str(content: &str) -> Result<Vec<MigratedPackage>, LpmError> {
    let entries = parse_entries(content)?;
    Ok(resolve_entries(entries))
}

struct BerryScalar(Option<String>);

impl<'de> Deserialize<'de> for BerryScalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ScalarVisitor;

        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = BerryScalar;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML scalar")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BerryScalar((!v.is_empty()).then(|| v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(BerryScalar((!v.is_empty()).then_some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(BerryScalar(Some(v.to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(BerryScalar(Some(v.to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(BerryScalar(Some(v.to_string())))
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(BerryScalar(Some(v.to_string())))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BerryScalar(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BerryScalar(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BerryScalar(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(BerryScalar(None))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

struct BerryDeps(Vec<(String, String)>);

impl<'de> Deserialize<'de> for BerryDeps {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DepsVisitor;

        impl<'de> Visitor<'de> for DepsVisitor {
            type Value = BerryDeps;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML dependency mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(name) = map.next_key::<BerryKeyString>()? {
                    let range = map.next_value::<BerryScalar>()?.0;
                    if let (Some(name), Some(range)) = (name.0, range)
                        && !name.is_empty()
                        && !range.is_empty()
                    {
                        out.push((name, range));
                    }
                }
                out.sort_by(|a, b| a.0.cmp(&b.0));
                Ok(BerryDeps(out))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BerryDeps(Vec::new()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BerryDeps(Vec::new()))
            }
        }

        deserializer.deserialize_any(DepsVisitor)
    }
}

struct BerryKeyString(Option<String>);

impl<'de> Deserialize<'de> for BerryKeyString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = BerryKeyString;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML string key")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BerryKeyString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(BerryKeyString(Some(v)))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BerryKeyString(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BerryKeyString(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(BerryKeyString(None))
            }
        }

        deserializer.deserialize_any(KeyVisitor)
    }
}

enum BerryPackageEntry {
    Mapping {
        version: Option<String>,
        resolution: Option<String>,
        dependencies: Vec<(String, String)>,
        optional_dependencies: Vec<(String, String)>,
    },
    NonMapping,
}

impl<'de> Deserialize<'de> for BerryPackageEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = BerryPackageEntry;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a Yarn Berry package entry mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version = None;
                let mut resolution = None;
                let mut dependencies = Vec::new();
                let mut optional_dependencies = Vec::new();
                while let Some(key) = map.next_key::<BerryKeyString>()? {
                    match key.0.as_deref() {
                        Some("version") => version = map.next_value::<BerryScalar>()?.0,
                        Some("resolution") => resolution = map.next_value::<BerryScalar>()?.0,
                        Some("dependencies") => dependencies = map.next_value::<BerryDeps>()?.0,
                        Some("optionalDependencies") => {
                            optional_dependencies = map.next_value::<BerryDeps>()?.0;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(BerryPackageEntry::Mapping {
                    version,
                    resolution,
                    dependencies,
                    optional_dependencies,
                })
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BerryPackageEntry::NonMapping)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BerryPackageEntry::NonMapping)
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

struct BerryLockfile(Vec<YarnEntry>);

impl<'de> Deserialize<'de> for BerryLockfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RootVisitor;

        impl<'de> Visitor<'de> for RootVisitor {
            type Value = BerryLockfile;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a Yarn Berry lockfile mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries: Vec<Option<YarnEntry>> = Vec::new();
                let mut entry_by_key: HashMap<String, usize> = HashMap::new();
                let mut raw_count = 0usize;
                let mut package_count = 0usize;

                while let Some(key) = map.next_key::<BerryKeyString>()? {
                    if raw_count == MAX_PACKAGES + 1 {
                        return Err(serde::de::Error::custom(format!(
                            "package map exceeds the {}-entry limit",
                            MAX_PACKAGES + 1
                        )));
                    }
                    let descriptor_key = key.0.ok_or_else(|| {
                        serde::de::Error::custom("yarn.lock: package descriptor must be text")
                    })?;
                    raw_count += 1;
                    if descriptor_key == "__metadata" {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let parsed = map.next_value::<BerryPackageEntry>()?;
                    let BerryPackageEntry::Mapping {
                        version,
                        resolution,
                        mut dependencies,
                        optional_dependencies,
                    } = parsed
                    else {
                        return Err(serde::de::Error::custom(format!(
                            "yarn.lock: package entry must be a mapping: {descriptor_key}"
                        )));
                    };
                    let version = version.filter(|v| !v.is_empty()).ok_or_else(|| {
                        serde::de::Error::custom(format!(
                            "yarn.lock: missing version for {descriptor_key}"
                        ))
                    })?;
                    let name = yarn_descriptor_name(&descriptor_key)
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            serde::de::Error::custom(format!(
                                "yarn.lock: invalid package descriptor: {descriptor_key}"
                            ))
                        })?;
                    dependencies.extend(optional_dependencies);
                    let (published_as, fetched_from, resolved) =
                        berry_resolution(&name, resolution.as_deref());
                    let entry = YarnEntry {
                        specifiers: split_descriptor_list(&descriptor_key),
                        name,
                        version,
                        resolved,
                        integrity: None,
                        deps_with_ranges: dependencies,
                        published_as,
                        fetched_from,
                    };
                    if let Some(&slot) = entry_by_key.get(&descriptor_key) {
                        entries[slot] = Some(entry);
                    } else {
                        package_count += 1;
                        if package_count > MAX_PACKAGES {
                            return Err(serde::de::Error::custom(format!(
                                "lockfile contains {package_count} packages (max: {MAX_PACKAGES}). This may indicate a corrupt lockfile."
                            )));
                        }
                        let slot = entries.len();
                        entries.push(Some(entry));
                        entry_by_key.insert(descriptor_key, slot);
                    }
                }

                Ok(BerryLockfile(entries.into_iter().flatten().collect()))
            }
        }

        deserializer.deserialize_map(RootVisitor)
    }
}

fn parse_berry_str(content: &str) -> Result<Vec<MigratedPackage>, LpmError> {
    let BerryLockfile(entries) = serde_yaml::from_str(content)
        .map_err(|e| LpmError::Migrate(format!("failed to parse Yarn Berry lockfile: {e}")))?;
    enforce_package_limit(entries.len())?;
    Ok(resolve_entries(entries))
}

fn resolve_entries(entries: Vec<YarnEntry>) -> Vec<MigratedPackage> {
    // Build specifier → version map for dependency resolution.
    // Uses owned Strings so the map doesn't borrow `entries`, allowing consumption below.
    let mut spec_map: HashMap<String, String> = HashMap::with_capacity(entries.len() * 2);
    for entry in &entries {
        for spec in &entry.specifiers {
            spec_map.insert(spec.clone(), entry.version.clone());
            insert_npm_protocol_aliases(&mut spec_map, spec, &entry.version);
        }
    }

    // Second pass: resolve dependency ranges to exact versions.
    let mut buf = String::new();
    let packages: Vec<MigratedPackage> = entries
        .into_iter()
        .map(|entry| {
            let dependencies: Vec<(String, String)> = entry
                .deps_with_ranges
                .iter()
                .filter_map(|(name, range)| {
                    resolve_dependency_version(&spec_map, name, range, &mut buf)
                        .map(|v| (name.clone(), v.to_owned()))
                })
                .collect();

            MigratedPackage {
                lockfile_key: None,
                name: entry.name,
                version: entry.version,
                resolved: entry.resolved,
                integrity: entry.integrity,
                dependencies,
                is_optional: false,
                is_dev: false,
                published_as: entry.published_as,
                fetched_from: entry.fetched_from,
            }
        })
        .collect();

    packages
}

pub(crate) fn is_berry_lockfile(content: &str) -> bool {
    content.contains("__metadata:") && content.lines().any(|line| line.trim() == "__metadata:")
}

fn split_descriptor_list(descriptor_key: &str) -> Vec<String> {
    descriptor_key
        .split(", ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn insert_npm_protocol_aliases(spec_map: &mut HashMap<String, String>, spec: &str, version: &str) {
    let Some((name, range)) = split_specifier(spec) else {
        return;
    };

    if let Some(range) = range.strip_prefix("npm:") {
        spec_map
            .entry(format!("{name}@{range}"))
            .or_insert_with(|| version.to_owned());
    } else {
        spec_map
            .entry(format!("{name}@npm:{range}"))
            .or_insert_with(|| version.to_owned());
    }
}

fn resolve_dependency_version<'a>(
    spec_map: &'a HashMap<String, String>,
    name: &str,
    range: &str,
    buf: &mut String,
) -> Option<&'a str> {
    lookup_spec(spec_map, name, range, buf)
        .or_else(|| {
            range
                .strip_prefix("npm:")
                .and_then(|r| lookup_spec(spec_map, name, r, buf))
        })
        .or_else(|| {
            if range.starts_with("npm:") {
                None
            } else {
                buf.clear();
                buf.push_str(name);
                buf.push('@');
                buf.push_str("npm:");
                buf.push_str(range);
                spec_map.get(buf.as_str()).map(String::as_str)
            }
        })
}

fn lookup_spec<'a>(
    spec_map: &'a HashMap<String, String>,
    name: &str,
    range: &str,
    buf: &mut String,
) -> Option<&'a str> {
    buf.clear();
    buf.push_str(name);
    buf.push('@');
    buf.push_str(range);
    spec_map.get(buf.as_str()).map(String::as_str)
}

struct YarnEntry {
    /// Raw specifiers like "accepts@~1.3.8", "@scope/pkg@^1.0.0".
    specifiers: Vec<String>,
    /// Package name extracted from the first specifier.
    name: String,
    /// Resolved exact version.
    version: String,
    /// Tarball download URL.
    resolved: Option<String>,
    /// SRI integrity hash.
    integrity: Option<String>,
    /// Dependencies as (name, range) — ranges not yet resolved.
    deps_with_ranges: Vec<(String, String)>,
    /// The name the package is published under, when an `npm:` alias
    /// installs it as `name`.
    published_as: Option<String>,
    /// Where Yarn fetched the package from.
    fetched_from: FetchedFrom,
}

/// Parser states for the line-by-line state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Expecting a package specifier line or blank/comment.
    TopLevel,
    /// Inside a package entry, reading 2-space-indented properties.
    InEntry,
    /// Inside a `dependencies:` or `optionalDependencies:` block, reading 4-space-indented lines.
    InDeps,
}

/// Split a specifier like `"accepts@~1.3.8"` or `"@scope/pkg@^1.0.0"` into (name, range).
/// The trick: find the LAST `@` that is NOT at position 0.
fn split_specifier(spec: &str) -> Option<(&str, &str)> {
    // Strip surrounding quotes if present.
    let s = spec.trim_matches('"');
    // Find last '@' that is not at index 0.
    let at_pos = s
        .char_indices()
        .rev()
        .find(|&(i, c)| c == '@' && i > 0)
        .map(|(i, _)| i)?;
    let name = &s[..at_pos];
    let range = &s[at_pos + 1..];
    if name.is_empty() || range.is_empty() {
        return None;
    }
    Some((name, range))
}

fn yarn_descriptor_name(descriptor: &str) -> Option<&str> {
    split_yarn_descriptor(descriptor).map(|(name, _)| name)
}

fn split_yarn_descriptor(descriptor: &str) -> Option<(&str, &str)> {
    let descriptor = descriptor.trim();
    if descriptor.starts_with('@') {
        let slash_pos = descriptor.find('/')?;
        let search_from = slash_pos + 1;
        let at_pos = descriptor[search_from..]
            .find('@')
            .map(|i| search_from + i)?;
        let name = &descriptor[..at_pos];
        let range = &descriptor[at_pos + 1..];
        if name.is_empty() || range.is_empty() {
            return None;
        }
        return Some((name, range));
    }

    let at_pos = descriptor.find('@')?;
    let name = &descriptor[..at_pos];
    let range = &descriptor[at_pos + 1..];
    if name.is_empty() || range.is_empty() {
        return None;
    }
    Some((name, range))
}

/// The name Yarn Berry's `resolution` locator publishes a package under,
/// when it isn't `name`; where Yarn fetched it from; and the URL the locator
/// records: a tarball URL, the archive URL a registry package carries when
/// its registry serves tarballs outside the npm layout, or an unsupported
/// reference for normalization to skip.
fn berry_resolution(
    name: &str,
    resolution: Option<&str>,
) -> (Option<String>, FetchedFrom, Option<String>) {
    const UNSUPPORTED_PREFIXES: &[&str] = &[
        "exec:",
        "file:",
        "git:",
        "git+",
        "github:",
        "link:",
        "patch:",
        "portal:",
        "workspace:",
    ];
    let Some((locator_name, reference)) = resolution.and_then(split_yarn_descriptor) else {
        return (None, FetchedFrom::Registry, None);
    };
    let published_as = (locator_name != name).then(|| locator_name.to_owned());
    if UNSUPPORTED_PREFIXES
        .iter()
        .any(|prefix| reference.starts_with(prefix))
    {
        return (
            published_as,
            FetchedFrom::Registry,
            Some(reference.to_owned()),
        );
    }
    if reference.starts_with("https://") || reference.starts_with("http://") {
        return (
            published_as,
            FetchedFrom::DependencySpec,
            Some(reference.to_owned()),
        );
    }
    let archive_url = reference.split_once("::").and_then(|(_, parameters)| {
        url::form_urlencoded::parse(parameters.as_bytes())
            .find(|(key, _)| key == "__archiveUrl")
            .map(|(_, url)| url.into_owned())
    });
    (published_as, FetchedFrom::Registry, archive_url)
}

/// The name Yarn v1 records a package as published under, when an `npm:`
/// alias installs it as `name`, and where Yarn fetched it from, by the
/// specifiers its entry resolves. A registry specifier, or an `npm:` alias,
/// wins over a tarball URL or Git specifier.
fn v1_fetched_from(name: &str, specifiers: &[String]) -> (Option<String>, FetchedFrom) {
    let registry_target = specifiers.iter().find_map(|specifier| {
        let (_, range) = split_yarn_descriptor(specifier)?;
        if let Some(target) = range.strip_prefix("npm:") {
            // Yarn v1 reads everything after `npm:` as `<name>[@<range>]`;
            // only a bare range names no other package.
            let is_range = lpm_semver::VersionReq::parse(target).is_ok();
            return Some(if is_range {
                name
            } else {
                npm_alias_target(target).unwrap_or(target)
            });
        }
        (!range_fetches_directly(range)).then_some(name)
    });
    match registry_target {
        Some(target) => (
            (target != name).then(|| target.to_owned()),
            FetchedFrom::Registry,
        ),
        None => (None, FetchedFrom::DependencySpec),
    }
}

/// The package an `npm:` alias names: `@scope/name@range` or `name@range`
/// give the name; a bare range or tag names none.
fn npm_alias_target(target: &str) -> Option<&str> {
    if target.starts_with('@') {
        return Some(split_yarn_descriptor(target).map_or(target, |(name, _)| name));
    }
    target
        .find('@')
        .filter(|&at| at > 0)
        .map(|at| &target[..at])
}

/// Whether a range names something fetched directly rather than a version
/// on a registry: a URL, a Git host or repository, or a local path. Semver
/// ranges and dist-tags never contain a `/` or a protocol.
fn range_fetches_directly(range: &str) -> bool {
    range.contains(':') || range.contains('/')
}

/// Flush the current entry and attempt to start a new one from a top-level specifier line.
///
/// Returns `Ok(Some(new_entry))` if `line` is a valid specifier line,
/// `Ok(None)` if not, or `Err` if the specifier is unparseable.
fn flush_and_start_new(
    line: &str,
    current: &mut Option<YarnEntry>,
    entries: &mut Vec<YarnEntry>,
) -> Result<Option<State>, LpmError> {
    if let Some(entry) = current.take() {
        push_entry(entries, entry)?;
    }

    let trimmed = line.trim_end();
    if !trimmed.starts_with(' ') && !trimmed.starts_with('\t') && trimmed.ends_with(':') {
        let spec_line = &trimmed[..trimmed.len() - 1];
        let specifiers: Vec<String> = spec_line
            .split(", ")
            .map(|s| s.trim().trim_matches('"').to_owned())
            .collect();
        let first_spec = &specifiers[0];
        let name = match split_yarn_descriptor(first_spec) {
            Some((name, _)) => name.to_owned(),
            None => {
                return Err(LpmError::Migrate(format!(
                    "yarn.lock: invalid specifier: {first_spec}"
                )));
            }
        };
        let (published_as, fetched_from) = v1_fetched_from(&name, &specifiers);
        *current = Some(YarnEntry {
            specifiers,
            name,
            version: String::new(),
            resolved: None,
            integrity: None,
            deps_with_ranges: Vec::new(),
            published_as,
            fetched_from,
        });
        Ok(Some(State::InEntry))
    } else {
        Err(LpmError::Migrate(format!(
            "yarn.lock: invalid top-level line: {line}"
        )))
    }
}

fn parse_entries(content: &str) -> Result<Vec<YarnEntry>, LpmError> {
    let mut entries: Vec<YarnEntry> = Vec::new();
    let mut state = State::TopLevel;
    let mut current: Option<YarnEntry> = None;

    for line in content.lines() {
        // Skip blank lines.
        if line.trim().is_empty() {
            // If we were in an entry, a blank line terminates it.
            if let Some(entry) = current.take() {
                push_entry(&mut entries, entry)?;
                state = State::TopLevel;
            }
            continue;
        }

        // Skip comment lines.
        if line.starts_with('#') {
            continue;
        }

        match state {
            State::TopLevel => {
                // Package specifier line: does NOT start with whitespace and ends with ':'.
                let trimmed = line.trim_end();
                if !trimmed.starts_with(' ') && !trimmed.starts_with('\t') && trimmed.ends_with(':')
                {
                    // Remove trailing ':'
                    let spec_line = &trimmed[..trimmed.len() - 1];
                    // Split by ", " for multiple specifiers.
                    let specifiers: Vec<String> = spec_line
                        .split(", ")
                        .map(|s| s.trim().trim_matches('"').to_owned())
                        .collect();

                    // Extract package name from first specifier.
                    let first_spec = &specifiers[0];
                    let name = match split_yarn_descriptor(first_spec) {
                        Some((name, _)) => name.to_owned(),
                        None => {
                            return Err(LpmError::Migrate(format!(
                                "yarn.lock: invalid specifier: {first_spec}"
                            )));
                        }
                    };
                    let (published_as, fetched_from) = v1_fetched_from(&name, &specifiers);

                    current = Some(YarnEntry {
                        specifiers,
                        name,
                        version: String::new(),
                        resolved: None,
                        integrity: None,
                        deps_with_ranges: Vec::new(),
                        published_as,
                        fetched_from,
                    });
                    state = State::InEntry;
                } else {
                    return Err(LpmError::Migrate(format!(
                        "yarn.lock: invalid top-level line: {line}"
                    )));
                }
            }
            State::InEntry => {
                let entry = current.as_mut().unwrap();

                if line.starts_with("    ") {
                    // 4-space indent inside a deps block that was entered from InEntry
                    // but state wasn't switched — shouldn't happen. Treat as deps if we just
                    // saw dependencies:.
                    // Actually this means we transitioned to InDeps but didn't set state.
                    // This branch shouldn't be reached with correct state transitions.
                    // Fallthrough to handle as a dep line.
                    let dep_line = line.trim();
                    if let Some((name, range)) = parse_dep_line(dep_line) {
                        entry.deps_with_ranges.push((name, range));
                    }
                } else if line.starts_with("  ") && !line.starts_with("    ") {
                    // 2-space indent: property of the current entry.
                    let trimmed = line.trim();
                    if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
                        state = State::InDeps;
                    } else if let Some(rest) = trimmed.strip_prefix("version ") {
                        entry.version = strip_quotes(rest).to_owned();
                    } else if let Some(rest) = trimmed.strip_prefix("resolved ") {
                        entry.resolved = Some(strip_quotes(rest).to_owned());
                    } else if let Some(rest) = trimmed.strip_prefix("integrity ") {
                        entry.integrity = Some(strip_quotes(rest).to_owned());
                    }
                    // Other properties (e.g., languageName, linkType) are ignored.
                } else {
                    // Non-indented line while in entry — flush and re-process as top-level.
                    state = flush_and_start_new(line, &mut current, &mut entries)?
                        .unwrap_or(State::TopLevel);
                }
            }
            State::InDeps => {
                let entry = current.as_mut().unwrap();

                if line.starts_with("    ") {
                    // 4-space indent: dependency line.
                    let dep_line = line.trim();
                    if let Some((name, range)) = parse_dep_line(dep_line) {
                        entry.deps_with_ranges.push((name, range));
                    }
                } else if line.starts_with("  ") && !line.starts_with("    ") {
                    // Back to 2-space indent: another property or another deps block.
                    state = State::InEntry;
                    let trimmed = line.trim();
                    if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
                        state = State::InDeps;
                    } else if let Some(rest) = trimmed.strip_prefix("version ") {
                        entry.version = strip_quotes(rest).to_owned();
                    } else if let Some(rest) = trimmed.strip_prefix("resolved ") {
                        entry.resolved = Some(strip_quotes(rest).to_owned());
                    } else if let Some(rest) = trimmed.strip_prefix("integrity ") {
                        entry.integrity = Some(strip_quotes(rest).to_owned());
                    }
                } else {
                    // Non-indented: entry ended — flush and re-process as top-level.
                    state = flush_and_start_new(line, &mut current, &mut entries)?
                        .unwrap_or(State::TopLevel);
                }
            }
        }
    }

    // Flush any remaining entry at end of file.
    if let Some(entry) = current.take() {
        push_entry(&mut entries, entry)?;
    }

    Ok(entries)
}

fn push_entry(entries: &mut Vec<YarnEntry>, entry: YarnEntry) -> Result<(), LpmError> {
    if entry.version.is_empty() {
        return Err(LpmError::Migrate(format!(
            "yarn.lock: missing version for {}",
            entry.name
        )));
    }
    enforce_package_limit(entries.len().saturating_add(1))?;
    entries.push(entry);
    Ok(())
}

/// Parse a dependency line like `"accepts" "~1.3.8"` or `accepts "~1.3.8"`.
fn parse_dep_line(line: &str) -> Option<(String, String)> {
    // Format: `"name" "range"` or `name "range"`.
    // Split on the space between the two quoted (or unquoted) values.
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    if let Some(stripped) = line.strip_prefix('"') {
        // Find closing quote of the name.
        let end_name = stripped.find('"')?;
        let name = &stripped[..end_name];
        let rest = stripped[end_name + 1..].trim_start();
        let range = strip_quotes(rest);
        Some((name.to_owned(), range.to_owned()))
    } else {
        // Unquoted name — split on first space.
        let mut parts = line.splitn(2, ' ');
        let name = parts.next()?;
        let range = strip_quotes(parts.next()?.trim());
        Some((name.to_owned(), range.to_owned()))
    }
}

/// Strip surrounding double quotes if present.
fn strip_quotes(s: &str) -> &str {
    s.trim_matches('"')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package<'a>(packages: &'a [MigratedPackage], name: &str) -> &'a MigratedPackage {
        packages
            .iter()
            .find(|package| package.name == name)
            .unwrap_or_else(|| panic!("{name} is missing from {packages:?}"))
    }

    #[test]
    fn a_yarn_v1_specifier_without_a_name_and_range_is_a_migration_error() {
        for input in [
            "# yarn lockfile v1\n\n\nnotapackage:\n  version \"1.0.0\"\n",
            "# yarn lockfile v1\n\n\nms@^2.1.3:\n  version \"2.1.3\"\nnotapackage:\n  version \"1.0.0\"\n",
        ] {
            let error = parse_str(input).expect_err("a specifier without @ must not parse");

            assert!(
                matches!(
                    &error,
                    LpmError::Migrate(message) if message == "yarn.lock: invalid specifier: notapackage"
                ),
                "{input:?}: {error:?}"
            );
        }
    }

    #[test]
    fn yarn_v1_entries_record_aliases_and_packages_fetched_from_their_specifiers() {
        let input = r#"# yarn lockfile v1


"utils@npm:@corp/utils@^1.0.0":
  version "1.0.0"
  resolved "https://npm.corp.example/@corp/utils/-/utils-1.0.0.tgz#abc"
  integrity sha512-utils==

"xlsx@https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz":
  version "0.20.3"
  resolved "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz#def"

"tool@github:owner/tool#0123456":
  version "2.0.0"
  resolved "https://codeload.github.com/owner/tool/tar.gz/0123456"

ms@^2.1.3:
  version "2.1.3"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#ghi"
"#;
        let packages = parse_str(input).unwrap();
        let utils = package(&packages, "utils");
        assert_eq!(utils.published_name(), "@corp/utils");
        assert_eq!(utils.fetched_from, FetchedFrom::Registry);
        assert_eq!(
            package(&packages, "xlsx").fetched_from,
            FetchedFrom::DependencySpec
        );
        assert_eq!(
            package(&packages, "tool").fetched_from,
            FetchedFrom::DependencySpec
        );
        assert_eq!(package(&packages, "ms").fetched_from, FetchedFrom::Registry);
        assert_eq!(package(&packages, "ms").published_as, None);
    }

    #[test]
    fn a_yarn_v1_alias_with_no_range_names_the_package_it_installs() {
        let input = r#"# yarn lockfile v1


"foo@npm:lodash":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"

"bar@npm:^1.0.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/bar/-/bar-1.2.0.tgz#def"
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(package(&packages, "foo").published_name(), "lodash");
        assert_eq!(package(&packages, "bar").published_as, None);
    }

    #[test]
    fn yarn_berry_resolutions_record_aliases_tarball_urls_and_archive_urls() {
        let input = r#"__metadata:
  version: 8
  cacheKey: 10

"utils@npm:@corp/utils@^1.0.0":
  version: 1.0.0
  resolution: "@corp/utils@npm:1.0.0"
  languageName: node
  linkType: hard

"xlsx@https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz":
  version: 0.20.3
  resolution: "xlsx@https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz"
  languageName: node
  linkType: hard

"lib@npm:^3.0.0":
  version: 3.0.0
  resolution: "lib@npm:3.0.0::__archiveUrl=https%3A%2F%2Fnpm.corp.example%2Fapi%2Flib-3.0.0.tgz"
  languageName: node
  linkType: hard
"#;
        let packages = parse_str(input).unwrap();
        let utils = package(&packages, "utils");
        assert_eq!(utils.published_name(), "@corp/utils");
        assert_eq!(utils.fetched_from, FetchedFrom::Registry);
        let xlsx = packages
            .iter()
            .find(|package| package.name == "xlsx")
            .unwrap();
        assert_eq!(xlsx.fetched_from, FetchedFrom::DependencySpec);
        assert_eq!(
            xlsx.resolved.as_deref(),
            Some("https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz")
        );
        let lib = packages
            .iter()
            .find(|package| package.name == "lib")
            .unwrap();
        assert_eq!(lib.fetched_from, FetchedFrom::Registry);
        assert_eq!(
            lib.resolved.as_deref(),
            Some("https://npm.corp.example/api/lib-3.0.0.tgz")
        );
    }

    #[test]
    fn parse_minimal() {
        let input = r#"# yarn lockfile v1


accepts@~1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz#0bf0be125b67"
  integrity sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "accepts");
        assert_eq!(packages[0].version, "1.3.8");
        assert_eq!(
            packages[0].resolved.as_deref(),
            Some("https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz#0bf0be125b67")
        );
        assert_eq!(
            packages[0].integrity.as_deref(),
            Some("sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw==")
        );
        assert!(packages[0].dependencies.is_empty());
    }

    #[test]
    fn parse_with_dependencies() {
        let input = r#"# yarn lockfile v1


accepts@~1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz"
  integrity sha512-abc==
  dependencies:
    mime-types "~2.1.34"

mime-types@~2.1.34:
  version "2.1.35"
  resolved "https://registry.yarnpkg.com/mime-types/-/mime-types-2.1.35.tgz"
  integrity sha512-def==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 2);

        let accepts = &packages[0];
        assert_eq!(accepts.name, "accepts");
        assert_eq!(accepts.dependencies.len(), 1);
        assert_eq!(accepts.dependencies[0].0, "mime-types");
        // Range ~2.1.34 resolves to exact version 2.1.35.
        assert_eq!(accepts.dependencies[0].1, "2.1.35");
    }

    #[test]
    fn parse_berry_with_dependencies() {
        let input = r#"# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 6
  cacheKey: 8

"accepts@npm:~1.3.8":
  version: 1.3.8
  resolution: "accepts@npm:1.3.8"
  checksum: 10c0/accepts
  languageName: node
  linkType: hard

"express@npm:^4.18.2":
  version: 4.22.1
  resolution: "express@npm:4.22.1"
  dependencies:
    accepts: "npm:~1.3.8"
  checksum: 10c0/express
  languageName: node
  linkType: hard
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 2);

        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.version, "4.22.1");
        assert_eq!(
            express.dependencies,
            vec![("accepts".to_string(), "1.3.8".to_string())]
        );
        assert!(express.integrity.is_none());
    }

    #[test]
    fn parse_berry_scoped_packages() {
        let input = r#"
__metadata:
  version: 8
  cacheKey: 10

"@babel/core@npm:^7.0.0":
  version: 7.24.5
  resolution: "@babel/core@npm:7.24.5"
  dependencies:
    "@babel/parser": "npm:^7.24.5"
  languageName: node
  linkType: hard

"@babel/parser@npm:^7.24.5":
  version: 7.24.6
  resolution: "@babel/parser@npm:7.24.6"
  languageName: node
  linkType: hard
"#;
        let packages = parse_str(input).unwrap();
        let core = packages.iter().find(|p| p.name == "@babel/core").unwrap();

        assert_eq!(core.version, "7.24.5");
        assert_eq!(
            core.dependencies,
            vec![("@babel/parser".to_string(), "7.24.6".to_string())]
        );
    }

    #[test]
    fn parse_berry_marks_workspace_resolution_as_unsupported() {
        let input = r#"
__metadata:
  version: 6
  cacheKey: 8

"workspace-a@workspace:packages/workspace-a":
  version: 0.0.0-use.local
  resolution: "workspace-a@workspace:packages/workspace-a"
  languageName: unknown
  linkType: soft
"#;
        let packages = parse_str(input).unwrap();

        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "workspace-a");
        assert_eq!(
            packages[0].resolved.as_deref(),
            Some("workspace:packages/workspace-a")
        );
    }

    #[test]
    fn parse_multiple_specifiers() {
        let input = r#"# yarn lockfile v1


express@^4.0.0, express@^4.17.0:
  version "4.22.1"
  resolved "https://registry.yarnpkg.com/express/-/express-4.22.1.tgz"
  integrity sha512-xyz==
  dependencies:
    accepts "~1.3.8"

accepts@~1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz"
  integrity sha512-abc==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 2);

        let express = &packages[0];
        assert_eq!(express.name, "express");
        assert_eq!(express.version, "4.22.1");
        assert_eq!(express.dependencies.len(), 1);
        assert_eq!(
            express.dependencies[0],
            ("accepts".to_owned(), "1.3.8".to_owned())
        );
    }

    #[test]
    fn parse_scoped_packages() {
        let input = r#"# yarn lockfile v1


"@babel/core@^7.0.0":
  version "7.24.5"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.5.tgz"
  integrity sha512-scoped==
  dependencies:
    "@babel/parser" "^7.24.5"

"@babel/parser@^7.24.5":
  version "7.24.6"
  resolved "https://registry.yarnpkg.com/@babel/parser/-/parser-7.24.6.tgz"
  integrity sha512-parser==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 2);

        let core = &packages[0];
        assert_eq!(core.name, "@babel/core");
        assert_eq!(core.version, "7.24.5");
        assert_eq!(core.dependencies.len(), 1);
        assert_eq!(core.dependencies[0].0, "@babel/parser");
        assert_eq!(core.dependencies[0].1, "7.24.6");

        let parser = &packages[1];
        assert_eq!(parser.name, "@babel/parser");
        assert_eq!(parser.version, "7.24.6");
    }

    #[test]
    fn parse_optional_dependencies() {
        let input = r#"# yarn lockfile v1


my-pkg@^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/my-pkg/-/my-pkg-1.2.3.tgz"
  integrity sha512-opt==
  dependencies:
    dep-a "^2.0.0"
  optionalDependencies:
    dep-b "^3.0.0"

dep-a@^2.0.0:
  version "2.1.0"
  resolved "https://registry.yarnpkg.com/dep-a/-/dep-a-2.1.0.tgz"

dep-b@^3.0.0:
  version "3.0.1"
  resolved "https://registry.yarnpkg.com/dep-b/-/dep-b-3.0.1.tgz"
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 3);

        let my_pkg = &packages[0];
        assert_eq!(my_pkg.name, "my-pkg");
        // Both dependencies and optionalDependencies are included.
        assert_eq!(my_pkg.dependencies.len(), 2);
        assert_eq!(
            my_pkg.dependencies[0],
            ("dep-a".to_owned(), "2.1.0".to_owned())
        );
        assert_eq!(
            my_pkg.dependencies[1],
            ("dep-b".to_owned(), "3.0.1".to_owned())
        );
    }

    #[test]
    fn parse_preserves_integrity() {
        let input = r#"# yarn lockfile v1


pkg@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/pkg/-/pkg-1.0.0.tgz"
  integrity sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(
            packages[0].integrity.as_deref(),
            Some(
                "sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw=="
            )
        );
    }

    #[test]
    fn parse_yarnpkg_resolved_url() {
        let input = r#"# yarn lockfile v1


lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffff9f8b1bc00823d00baf9d"; echo
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 1);
        assert!(
            packages[0]
                .resolved
                .as_ref()
                .unwrap()
                .starts_with("https://registry.yarnpkg.com/")
        );
    }

    #[test]
    fn parse_skips_comments() {
        let input = r#"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1
# some other comment


pkg@^1.0.0:
  version "1.0.0"
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "pkg");
        assert_eq!(packages[0].version, "1.0.0");
    }

    #[test]
    fn parse_empty_lockfile() {
        let input = r#"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"#;
        let packages = parse_str(input).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn mark_dev_optional_from_package_json() {
        // yarn v1 doesn't encode dev/optional at entry level
        let input = r#"# yarn lockfile v1


test-lib@^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/test-lib/-/test-lib-1.2.3.tgz"
  integrity sha512-test==

prod-lib@^2.0.0:
  version "2.0.1"
  resolved "https://registry.yarnpkg.com/prod-lib/-/prod-lib-2.0.1.tgz"
  integrity sha512-prod==
"#;
        let mut packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 2);

        // Before marking, both are false
        assert!(!packages.iter().any(|p| p.is_dev));

        // Mark dev deps
        let dev_deps: std::collections::HashSet<String> =
            ["test-lib".to_string()].into_iter().collect();
        let optional_deps: std::collections::HashSet<String> = std::collections::HashSet::new();
        crate::normalize::mark_dev_optional(&mut packages, &dev_deps, &optional_deps);

        let test_lib = packages.iter().find(|p| p.name == "test-lib").unwrap();
        assert!(test_lib.is_dev, "test-lib should be marked as dev");

        let prod_lib = packages.iter().find(|p| p.name == "prod-lib").unwrap();
        assert!(!prod_lib.is_dev, "prod-lib should NOT be marked as dev");
    }

    #[test]
    fn parse_real_world_small() {
        let input = r#"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


accepts@~1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz#0bf0be125b67014adcb0b0921e62db7bffe16b2e"
  integrity sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw==
  dependencies:
    mime-types "~2.1.34"
    negotiator "0.6.3"

mime-types@~2.1.34:
  version "2.1.35"
  resolved "https://registry.yarnpkg.com/mime-types/-/mime-types-2.1.35.tgz#381a871b62a734450660ae3deee44813f70d959a"
  integrity sha512-ZDY+bPm5zTTF+YpCrAU9nK0UgICYPT0QtT1NZWFv4s++TNkcgVaT0g6+4R2uI4MjQjzysHB1zxuWL50hzaeXiw==
  dependencies:
    mime-db "1.52.0"

mime-db@1.52.0:
  version "1.52.0"
  resolved "https://registry.yarnpkg.com/mime-db/-/mime-db-1.52.0.tgz#bbabcdc02859f4987301c856e3387ce5ec43bf70"
  integrity sha512-sPU4uV7dYlvtWJxwwxHD0PuihVNiE7TyAbQ5SWxDCB9mUYvOgroQOwYQQOKPJ8CIbE+1ETVlOoK1UC2nU3gYvg==

negotiator@0.6.3:
  version "0.6.3"
  resolved "https://registry.yarnpkg.com/negotiator/-/negotiator-0.6.3.tgz#58e323a72fedc0d6f9cd4d31fe49f51479590e6c"
  integrity sha512-+EUsqGPLsM+j/zdChZjsnX51g28XR3AYNjxhMe5ShFKOqF8aKOJ2Wrcag4+Dqg7mu7kHp94KQQlMiLfOk0UXw==
"#;
        let packages = parse_str(input).unwrap();
        assert_eq!(packages.len(), 4);

        // Check accepts has correct deps resolved.
        let accepts = packages.iter().find(|p| p.name == "accepts").unwrap();
        assert_eq!(accepts.version, "1.3.8");
        assert_eq!(accepts.dependencies.len(), 2);
        assert!(
            accepts
                .dependencies
                .contains(&("mime-types".to_owned(), "2.1.35".to_owned()))
        );
        assert!(
            accepts
                .dependencies
                .contains(&("negotiator".to_owned(), "0.6.3".to_owned()))
        );

        // Check mime-types has deps resolved.
        let mime_types = packages.iter().find(|p| p.name == "mime-types").unwrap();
        assert_eq!(mime_types.version, "2.1.35");
        assert_eq!(mime_types.dependencies.len(), 1);
        assert_eq!(
            mime_types.dependencies[0],
            ("mime-db".to_owned(), "1.52.0".to_owned())
        );

        // Check leaf packages have no deps.
        let mime_db = packages.iter().find(|p| p.name == "mime-db").unwrap();
        assert!(mime_db.dependencies.is_empty());
        let negotiator = packages.iter().find(|p| p.name == "negotiator").unwrap();
        assert!(negotiator.dependencies.is_empty());

        // All have integrity.
        for pkg in &packages {
            assert!(
                pkg.integrity.is_some(),
                "missing integrity for {}",
                pkg.name
            );
        }

        // All have resolved URLs.
        for pkg in &packages {
            assert!(pkg.resolved.is_some(), "missing resolved for {}", pkg.name);
            assert!(
                pkg.resolved
                    .as_ref()
                    .unwrap()
                    .starts_with("https://registry.yarnpkg.com/")
            );
        }
    }

    #[test]
    fn berry_package_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(crate::MAX_PACKAGES * 38);
        lockfile.push_str("__metadata:\n  version: 8\n");
        for index in 0..crate::MAX_PACKAGES {
            writeln!(lockfile, "p{index}@npm:1.0.0:\n  version: 1.0.0").unwrap();
        }
        lockfile.push_str("overflow@npm:1.0.0: [\n");

        let error = parse_str(&lockfile).unwrap_err();

        assert!(error.to_string().contains("package map exceeds"));
    }

    #[test]
    fn yarn_berry_direct_pins_skip_root_excluded_malformed_nested_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","!packages/suite/sub/ignored"]}"#,
        )
        .unwrap();
        let suite = root.join("packages/suite");
        let kept = suite.join("sub/kept");
        let ignored = suite.join("sub/ignored");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::create_dir_all(&ignored).unwrap();
        std::fs::write(
            suite.join("package.json"),
            r#"{"name":"suite","workspaces":["sub/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            kept.join("package.json"),
            r#"{"name":"kept","version":"1.0.0","dependencies":{"ms":"^2.1.0"}}"#,
        )
        .unwrap();
        std::fs::write(ignored.join("package.json"), "{ invalid json").unwrap();

        let lockfile = r#"__metadata:
  version: 8

"ms@npm:^2.1.0":
  version: 2.1.2
  resolution: "ms@npm:2.1.2"
  checksum: 10/deadbeef
"#;
        let pins = parse_str_with_pins(lockfile, root).unwrap().direct_pins;
        assert_eq!(
            pins.get("packages/suite/sub/kept")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.2"),
            "kept nested member must still receive its direct pin when excluded sibling is malformed: {pins:?}"
        );
        assert!(
            !pins.contains_key("packages/suite/sub/ignored"),
            "excluded nested member must not appear in direct pins: {pins:?}"
        );
    }
}
