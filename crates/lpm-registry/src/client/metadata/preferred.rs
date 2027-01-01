mod latest;
pub(super) mod resolver_cache;
mod stale_view;

pub use latest::LocalProjectionProbeRequest;

#[cfg(test)]
mod latest_tests;

use super::*;
use serde::de::{DeserializeSeed, Error, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::borrow::Cow;

#[derive(serde::Deserialize)]
struct PreferredCoverageHeader {
    metadata: PreferredCoverageMetadata,
    versions_complete: bool,
    #[serde(default)]
    covered_ranges: Vec<String>,
}

#[derive(serde::Deserialize)]
struct PreferredCoverageVersion {
    #[serde(default)]
    deprecated: Option<serde_json::Value>,
}

impl PreferredCoverageVersion {
    fn is_deprecated(&self) -> bool {
        match self.deprecated.as_ref() {
            Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
            Some(serde_json::Value::Bool(b)) => *b,
            _ => false,
        }
    }
}

#[derive(serde::Deserialize)]
struct PreferredCoverageMetadata {
    name: String,
    #[serde(default, rename = "dist-tags")]
    dist_tags: HashMap<String, String>,
    #[serde(default)]
    versions: HashMap<String, PreferredCoverageVersion>,
}

pub(super) enum StalePreferredCoverage {
    Complete,
    Partial {
        latest: Option<String>,
        covered_ranges: Vec<String>,
    },
}

impl StalePreferredCoverage {
    pub(super) fn covers(&self, range_raw: Option<&str>, accepts: &impl Fn(&str) -> bool) -> bool {
        match self {
            Self::Complete => true,
            Self::Partial {
                latest,
                covered_ranges,
            } => {
                latest.as_deref().is_some_and(accepts)
                    || range_raw.is_some_and(|raw| covered_ranges.iter().any(|r| r == raw))
            }
        }
    }
}

pub(super) fn read_stale_preferred_coverage_from_entry(
    entry: &mut super::super::cache::OpenedMetadataCacheEntry,
    expected_name: &str,
) -> Option<StalePreferredCoverage> {
    let header = super::super::cache::decode_metadata_cache_payload::<PreferredCoverageHeader>(
        &mut entry.reader,
    )?;
    if header.metadata.name != expected_name {
        return None;
    }
    if header.versions_complete {
        Some(StalePreferredCoverage::Complete)
    } else {
        let latest = header
            .metadata
            .dist_tags
            .get("latest")
            .filter(|latest| {
                header
                    .metadata
                    .versions
                    .get(*latest)
                    .is_some_and(|version| !version.is_deprecated())
            })
            .cloned();
        let covered_ranges = if header
            .metadata
            .versions
            .values()
            .any(|v| !v.is_deprecated())
        {
            header.covered_ranges
        } else {
            Vec::new()
        };
        if latest.is_none() && covered_ranges.is_empty() {
            None
        } else {
            Some(StalePreferredCoverage::Partial {
                latest,
                covered_ranges,
            })
        }
    }
}

fn read_stale_preferred_validator_and_coverage(
    path: &std::path::Path,
    expected_name: &str,
) -> Option<(CacheValidator, StalePreferredCoverage)> {
    let mut entry = super::super::cache::open_metadata_cache_entry(path)?;
    let etag = entry.header.etag.clone()?;
    let validated_at = entry.modified.checked_sub(entry.header.fresh_for)?;
    let age_seconds = std::time::SystemTime::now()
        .duration_since(validated_at)
        .ok()
        .map(|age| age.as_secs());
    let coverage = read_stale_preferred_coverage_from_entry(&mut entry, expected_name)?;
    Some((
        CacheValidator {
            etag: Some(etag),
            age_seconds,
        },
        coverage,
    ))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PreferredMetadata {
    metadata: PackageMetadata,
    versions_complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    covered_ranges: Vec<String>,
}

struct PreferredMetadataArc {
    metadata: Arc<PackageMetadata>,
    versions_complete: bool,
    covered_ranges: Vec<String>,
}

impl serde::Serialize for PreferredMetadataArc {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let field_count = if self.covered_ranges.is_empty() { 2 } else { 3 };
        let mut state = serializer.serialize_struct("PreferredMetadata", field_count)?;
        state.serialize_field("metadata", self.metadata.as_ref())?;
        state.serialize_field("versions_complete", &self.versions_complete)?;
        if !self.covered_ranges.is_empty() {
            state.serialize_field("covered_ranges", &self.covered_ranges)?;
        }
        state.end()
    }
}

#[derive(serde::Deserialize)]
struct ResolverPreferred {
    metadata: resolver_cache::ResolverMetadata,
    versions_complete: bool,
    #[serde(default)]
    covered_ranges: Vec<String>,
}

impl From<ResolverPreferred> for PreferredMetadata {
    fn from(value: ResolverPreferred) -> Self {
        Self {
            metadata: value.metadata.0,
            versions_complete: value.versions_complete,
            covered_ranges: value.covered_ranges,
        }
    }
}

impl PreferredMetadata {
    fn is_valid(&self, name: &str) -> bool {
        batch_metadata_entry_matches_name(name, &self.metadata)
            && (self.versions_complete
                || self.metadata.dist_tags.get("latest").is_some_and(|latest| {
                    self.metadata.versions.get(latest).is_some_and(|manifest| {
                        manifest.name == name && manifest.version == *latest
                    })
                })
                || (!self.covered_ranges.is_empty() && !self.metadata.versions.is_empty()))
    }

    fn covers(&self, range_raw: Option<&str>, accepts: &impl Fn(&str) -> bool) -> bool {
        self.versions_complete
            || self.metadata.dist_tags.get("latest").is_some_and(|latest| {
                accepts(latest)
                    && self
                        .metadata
                        .versions
                        .get(latest)
                        .is_some_and(|manifest| !manifest.is_deprecated())
            })
            || range_raw.is_some_and(|raw| {
                self.covered_ranges.iter().any(|covered| covered == raw)
                    && self.metadata.versions.values().any(|m| !m.is_deprecated())
            })
    }
}

struct PreferredVersions<'a, F> {
    latest: Option<&'a str>,
    accepts: &'a F,
    collect_matching: bool,
}

struct SelectedRecords<'a> {
    latest: Option<&'a RawValue>,
    newest_stable: Option<(String, &'a RawValue)>,
    matching: Vec<(lpm_semver::Version, String, &'a RawValue)>,
}

impl<'de, F: Fn(&str) -> bool> DeserializeSeed<'de> for PreferredVersions<'_, F> {
    type Value = SelectedRecords<'de>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, F: Fn(&str) -> bool> Visitor<'de> for PreferredVersions<'_, F> {
    type Value = SelectedRecords<'de>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("npm version records")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut latest = None;
        let mut newest: Option<(lpm_semver::Version, Cow<'de, str>, &'de RawValue)> = None;
        let mut matching = Vec::new();
        while let Some(version) = map.next_key_seed(super::version_selection::StringSeed)? {
            let record = map.next_value::<&RawValue>()?;
            if self.latest == Some(version.as_ref()) {
                latest = Some(record);
            }
            let is_prerelease_candidate = version
                .split_once('+')
                .map_or(version.as_ref(), |(core, _)| core)
                .contains('-');
            let mut parsed_stable: Option<lpm_semver::Version> = None;
            if !is_prerelease_candidate
                && let Ok(parsed) = lpm_semver::Version::parse(&version)
                && !parsed.is_prerelease()
            {
                if newest
                    .as_ref()
                    .is_none_or(|(current, _, _)| &parsed >= current)
                {
                    newest = Some((parsed.clone(), version.clone(), record));
                }
                parsed_stable = Some(parsed);
            }
            if self.collect_matching && (self.accepts)(&version) {
                let parsed = match parsed_stable {
                    Some(parsed) => Some(parsed),
                    None => lpm_semver::Version::parse(&version).ok(),
                };
                if let Some(parsed) = parsed {
                    matching.push((parsed, version.into_owned(), record));
                }
            }
        }
        Ok(SelectedRecords {
            latest,
            newest_stable: newest.map(|(_, name, record)| (name.into_owned(), record)),
            matching,
        })
    }
}

struct OptionalPreferredVersions<'a, F> {
    latest: Option<&'a str>,
    accepts: &'a F,
    collect_matching: bool,
}

impl<'de, F: Fn(&str) -> bool> DeserializeSeed<'de> for OptionalPreferredVersions<'_, F> {
    type Value = Option<SelectedRecords<'de>>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de, F: Fn(&str) -> bool> Visitor<'de> for OptionalPreferredVersions<'_, F> {
    type Value = Option<SelectedRecords<'de>>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("optional npm version records")
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        PreferredVersions {
            latest: self.latest,
            accepts: self.accepts,
            collect_matching: self.collect_matching,
        }
        .deserialize(deserializer)
        .map(Some)
    }
}

struct SinglePassCatalog<'a, F> {
    expected_name: &'a str,
    range_raw: Option<&'a str>,
    accepts: &'a F,
}

enum SinglePassVersions<'a> {
    Selected {
        latest: Option<String>,
        latest_accepted: bool,
        selected: SelectedRecords<'a>,
    },
    Raw(&'a RawValue),
}

struct SinglePassParsed<'a> {
    name: Option<Cow<'a, str>>,
    description: Option<&'a RawValue>,
    modified: Option<String>,
    dist_tags: HashMap<String, String>,
    versions: Option<SinglePassVersions<'a>>,
    time: Option<&'a RawValue>,
    downloads: Option<&'a RawValue>,
    distribution_mode: Option<&'a RawValue>,
    package_type: Option<&'a RawValue>,
    latest_version: Option<&'a RawValue>,
    ecosystem: Option<&'a RawValue>,
}

impl<'de, F: Fn(&str) -> bool> DeserializeSeed<'de> for SinglePassCatalog<'_, F> {
    type Value = SinglePassParsed<'de>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, F: Fn(&str) -> bool> Visitor<'de> for SinglePassCatalog<'_, F> {
    type Value = SinglePassParsed<'de>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("npm packument catalog object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        const SEEN_NAME: u16 = 1 << 0;
        const SEEN_DESCRIPTION: u16 = 1 << 1;
        const SEEN_MODIFIED: u16 = 1 << 2;
        const SEEN_DIST_TAGS: u16 = 1 << 3;
        const SEEN_VERSIONS: u16 = 1 << 4;
        const SEEN_TIME: u16 = 1 << 5;
        const SEEN_DOWNLOADS: u16 = 1 << 6;
        const SEEN_DISTRIBUTION_MODE: u16 = 1 << 7;
        const SEEN_PACKAGE_TYPE: u16 = 1 << 8;
        const SEEN_LATEST_VERSION: u16 = 1 << 9;
        const SEEN_ECOSYSTEM: u16 = 1 << 10;

        let mut seen: u16 = 0;
        let mut saw_dist_tags = false;
        let mut mark = |bit: u16, field: &'static str| -> Result<(), M::Error> {
            if seen & bit != 0 {
                return Err(serde::de::Error::duplicate_field(field));
            }
            seen |= bit;
            Ok(())
        };

        let mut out = SinglePassParsed {
            name: None,
            description: None,
            modified: None,
            dist_tags: HashMap::new(),
            versions: None,
            time: None,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            ecosystem: None,
        };
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "name" => {
                    mark(SEEN_NAME, "name")?;
                    let parsed_name = map.next_value::<Cow<'de, str>>()?;
                    if parsed_name != self.expected_name {
                        return Err(serde::de::Error::custom(
                            "package history identity does not match request",
                        ));
                    }
                    out.name = Some(parsed_name);
                }
                "description" => {
                    mark(SEEN_DESCRIPTION, "description")?;
                    out.description = map.next_value()?;
                }
                "modified" => {
                    mark(SEEN_MODIFIED, "modified")?;
                    out.modified = map.next_value()?;
                }
                "dist-tags" => {
                    mark(SEEN_DIST_TAGS, "dist-tags")?;
                    out.dist_tags = map.next_value()?;
                    saw_dist_tags = true;
                }
                "versions" => {
                    mark(SEEN_VERSIONS, "versions")?;
                    // Standard npm packuments place `dist-tags` before
                    // `versions`. Stream `versions` directly through
                    // `PreferredVersions` in a single pass instead of scanning
                    // the multi-megabyte map twice via `&RawValue`.
                    if saw_dist_tags {
                        let latest = out.dist_tags.get("latest").cloned();
                        let latest_accepted = latest
                            .as_deref()
                            .is_some_and(|latest| (self.accepts)(latest));
                        if latest_accepted || self.range_raw.is_some() {
                            out.versions = map
                                .next_value_seed(OptionalPreferredVersions {
                                    latest: latest.as_deref(),
                                    accepts: self.accepts,
                                    collect_matching: !latest_accepted && self.range_raw.is_some(),
                                })?
                                .map(|selected| SinglePassVersions::Selected {
                                    latest,
                                    latest_accepted,
                                    selected,
                                });
                        } else {
                            out.versions = map
                                .next_value::<Option<&'de RawValue>>()?
                                .map(SinglePassVersions::Raw);
                        }
                    } else {
                        out.versions = map
                            .next_value::<Option<&'de RawValue>>()?
                            .map(SinglePassVersions::Raw);
                    }
                }
                "time" => {
                    mark(SEEN_TIME, "time")?;
                    out.time = map.next_value()?;
                }
                "downloads" => {
                    mark(SEEN_DOWNLOADS, "downloads")?;
                    out.downloads = map.next_value()?;
                }
                "distributionMode" => {
                    mark(SEEN_DISTRIBUTION_MODE, "distributionMode")?;
                    out.distribution_mode = map.next_value()?;
                }
                "packageType" => {
                    mark(SEEN_PACKAGE_TYPE, "packageType")?;
                    out.package_type = map.next_value()?;
                }
                "latestVersion" => {
                    mark(SEEN_LATEST_VERSION, "latestVersion")?;
                    out.latest_version = map.next_value()?;
                }
                "ecosystem" => {
                    mark(SEEN_ECOSYSTEM, "ecosystem")?;
                    out.ecosystem = map.next_value()?;
                }
                _ => {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(out)
    }
}

/// Minimum raw packument body size (256 KiB) required before non-`latest`
/// range requests use selective partial decoding instead of storing complete
/// history on the single HTTP GET. Small multi-major packuments (e.g.,
/// `semver`, `ms`, `debug`) decode completely in <1 ms so subsequent ranges
/// never pay a second network round-trip, while large multi-MB packuments
/// (`@prisma/client`, `next`, `typescript`, `storybook`) skip decoding
/// thousands of unreferenced versions.
const SELECTIVE_RANGE_MIN_BYTES: usize = 256 * 1024;

fn parse_preferred(
    bytes: &[u8],
    name: &str,
    range_raw: Option<&str>,
    accepts: &impl Fn(&str) -> bool,
) -> Result<PreferredMetadata, serde_json::Error> {
    parse_preferred_with_selective_min_bytes(
        bytes,
        name,
        range_raw,
        accepts,
        SELECTIVE_RANGE_MIN_BYTES,
    )
}

fn parse_preferred_with_selective_min_bytes(
    bytes: &[u8],
    name: &str,
    range_raw: Option<&str>,
    accepts: &impl Fn(&str) -> bool,
    selective_min_bytes: usize,
) -> Result<PreferredMetadata, serde_json::Error> {
    let effective_range_raw = range_raw.filter(|_| bytes.len() >= selective_min_bytes);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = SinglePassCatalog {
        expected_name: name,
        range_raw: effective_range_raw,
        accepts,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;

    let Some(parsed_name) = parsed.name else {
        return Err(serde::de::Error::missing_field("name"));
    };
    if parsed_name != name {
        return Err(serde_json::Error::custom(
            "package history identity does not match request",
        ));
    }
    let full = |raw_versions: Option<&RawValue>,
                parsed_name: Cow<'_, str>,
                modified: Option<String>,
                dist_tags: HashMap<String, String>,
                description: Option<&RawValue>,
                time_raw: Option<&RawValue>,
                downloads_raw: Option<&RawValue>,
                distribution_mode: Option<&RawValue>,
                package_type: Option<&RawValue>,
                latest_version: Option<&RawValue>,
                ecosystem: Option<&RawValue>|
     -> Result<PreferredMetadata, serde_json::Error> {
        let metadata = if let Some(raw_versions) = raw_versions {
            let versions = resolver_cache::deserialize_versions_str(raw_versions.get())?;
            let time: HashMap<String, String> = match time_raw {
                Some(raw_time) => {
                    serde_json::from_str::<Option<HashMap<String, String>>>(raw_time.get())?
                        .unwrap_or_default()
                }
                None => HashMap::new(),
            };
            let parse_opt = |raw: Option<&RawValue>| -> Result<Option<String>, serde_json::Error> {
                match raw {
                    Some(raw) => serde_json::from_str(raw.get()),
                    None => Ok(None),
                }
            };
            let downloads: Option<u64> = match downloads_raw {
                Some(raw) => serde_json::from_str(raw.get())?,
                None => None,
            };
            PackageMetadata {
                name: parsed_name.into_owned(),
                description: parse_opt(description)?,
                license: None,
                homepage: None,
                modified,
                dist_tags,
                versions,
                time,
                downloads,
                distribution_mode: parse_opt(distribution_mode)?,
                package_type: parse_opt(package_type)?,
                latest_version: parse_opt(latest_version)?,
                latest_hint: Default::default(),
                ecosystem: parse_opt(ecosystem)?,
            }
        } else {
            serde_json::from_slice::<resolver_cache::ResolverMetadata>(bytes)?.0
        };
        if !batch_metadata_entry_matches_name(name, &metadata) {
            return Err(serde_json::Error::custom(
                "package history identity does not match request",
            ));
        }
        Ok(PreferredMetadata {
            metadata,
            versions_complete: true,
            covered_ranges: Vec::new(),
        })
    };

    let (latest, latest_accepted, selected, raw_fallback) = match parsed.versions {
        Some(SinglePassVersions::Selected {
            latest,
            latest_accepted,
            selected,
        }) => (latest, latest_accepted, Some(selected), None),
        Some(SinglePassVersions::Raw(records)) => {
            let latest = parsed.dist_tags.get("latest").cloned();
            let latest_accepted = latest.as_deref().is_some_and(accepts);
            if latest_accepted || effective_range_raw.is_some() {
                let mut v_deserializer = serde_json::Deserializer::from_str(records.get());
                let selected = PreferredVersions {
                    latest: latest.as_deref(),
                    accepts,
                    collect_matching: !latest_accepted && effective_range_raw.is_some(),
                }
                .deserialize(&mut v_deserializer)?;
                v_deserializer.end()?;
                (latest, latest_accepted, Some(selected), Some(records))
            } else {
                (None, false, None, Some(records))
            }
        }
        None => (None, false, None, None),
    };

    let Some(mut selected) = selected else {
        return full(
            raw_fallback,
            parsed_name,
            parsed.modified,
            parsed.dist_tags,
            parsed.description,
            parsed.time,
            parsed.downloads,
            parsed.distribution_mode,
            parsed.package_type,
            parsed.latest_version,
            parsed.ecosystem,
        );
    };

    if latest_accepted {
        let (Some(latest), Some(latest_record)) = (latest, selected.latest) else {
            return full(
                raw_fallback,
                parsed_name,
                parsed.modified,
                parsed.dist_tags,
                parsed.description,
                parsed.time,
                parsed.downloads,
                parsed.distribution_mode,
                parsed.package_type,
                parsed.latest_version,
                parsed.ecosystem,
            );
        };
        let mut versions = HashMap::with_capacity(2);
        for (version, record) in std::iter::once((latest.clone(), latest_record)).chain(
            selected
                .newest_stable
                .filter(|(version, _)| version != &latest),
        ) {
            let manifest: VersionMetadata =
                serde_json::from_str::<resolver_cache::ResolverVersion>(record.get())?.0;
            if manifest.name != name
                || manifest.version != version
                || (version == latest && manifest.is_deprecated())
            {
                return full(
                    raw_fallback,
                    parsed_name,
                    parsed.modified,
                    parsed.dist_tags,
                    parsed.description,
                    parsed.time,
                    parsed.downloads,
                    parsed.distribution_mode,
                    parsed.package_type,
                    parsed.latest_version,
                    parsed.ecosystem,
                );
            }
            versions.insert(version, manifest);
        }
        let result = PreferredMetadata {
            metadata: PackageMetadata {
                name: name.to_owned(),
                description: None,
                license: None,
                homepage: None,
                modified: parsed.modified,
                dist_tags: parsed.dist_tags,
                versions,
                time: HashMap::new(),
                downloads: None,
                distribution_mode: None,
                package_type: None,
                latest_version: None,
                latest_hint: Default::default(),
                ecosystem: None,
            },
            versions_complete: false,
            covered_ranges: Vec::new(),
        };
        if result.metadata.dist_tags.get("latest").map(String::as_str) != Some(latest.as_str())
            || !result.is_valid(name)
        {
            return full(
                raw_fallback,
                parsed_name,
                result.metadata.modified,
                result.metadata.dist_tags,
                parsed.description,
                parsed.time,
                parsed.downloads,
                parsed.distribution_mode,
                parsed.package_type,
                parsed.latest_version,
                parsed.ecosystem,
            );
        }
        return Ok(result);
    }

    // Non-matching `latest` with an explicit semver range on a large packument:
    // decode matching versions lazily in descending semver order until we find
    // the highest non-deprecated match (preserving DECISIONS.md #19 & Trap #9).
    // If no non-deprecated match exists, fall back to complete history.
    let Some(range_raw) = effective_range_raw else {
        return full(
            raw_fallback,
            parsed_name,
            parsed.modified,
            parsed.dist_tags,
            parsed.description,
            parsed.time,
            parsed.downloads,
            parsed.distribution_mode,
            parsed.package_type,
            parsed.latest_version,
            parsed.ecosystem,
        );
    };
    // Reverse before stable descending sort so duplicate JSON keys resolve
    // last-wins identically to full `HashMap` deserialization.
    selected.matching.reverse();
    selected.matching.sort_by(|a, b| b.0.cmp(&a.0));
    let mut seen_raw_keys: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(selected.matching.len());
    selected
        .matching
        .retain(|(_, key, _)| seen_raw_keys.insert(key.clone()));
    let mut chosen: Option<(String, VersionMetadata)> = None;
    for (_, version, record) in selected.matching {
        let manifest: VersionMetadata =
            serde_json::from_str::<resolver_cache::ResolverVersion>(record.get())?.0;
        if manifest.name != name || manifest.version != version {
            return full(
                raw_fallback,
                parsed_name,
                parsed.modified,
                parsed.dist_tags,
                parsed.description,
                parsed.time,
                parsed.downloads,
                parsed.distribution_mode,
                parsed.package_type,
                parsed.latest_version,
                parsed.ecosystem,
            );
        }
        if !manifest.is_deprecated() {
            chosen = Some((version, manifest));
            break;
        }
    }
    let Some((chosen_version, chosen_manifest)) = chosen else {
        return full(
            raw_fallback,
            parsed_name,
            parsed.modified,
            parsed.dist_tags,
            parsed.description,
            parsed.time,
            parsed.downloads,
            parsed.distribution_mode,
            parsed.package_type,
            parsed.latest_version,
            parsed.ecosystem,
        );
    };
    let mut versions = HashMap::with_capacity(3);
    versions.insert(chosen_version.clone(), chosen_manifest);
    if let (Some(latest_ver), Some(latest_rec)) = (latest, selected.latest)
        && latest_ver != chosen_version
    {
        let manifest: VersionMetadata =
            serde_json::from_str::<resolver_cache::ResolverVersion>(latest_rec.get())?.0;
        if manifest.name != name || manifest.version != latest_ver {
            return full(
                raw_fallback,
                parsed_name,
                parsed.modified,
                parsed.dist_tags,
                parsed.description,
                parsed.time,
                parsed.downloads,
                parsed.distribution_mode,
                parsed.package_type,
                parsed.latest_version,
                parsed.ecosystem,
            );
        }
        if !manifest.is_deprecated() {
            versions.insert(latest_ver, manifest);
        }
    }
    if let Some((newest_ver, newest_rec)) = selected.newest_stable
        && !versions.contains_key(&newest_ver)
    {
        let manifest: VersionMetadata =
            serde_json::from_str::<resolver_cache::ResolverVersion>(newest_rec.get())?.0;
        if manifest.name != name || manifest.version != newest_ver {
            return full(
                raw_fallback,
                parsed_name,
                parsed.modified,
                parsed.dist_tags,
                parsed.description,
                parsed.time,
                parsed.downloads,
                parsed.distribution_mode,
                parsed.package_type,
                parsed.latest_version,
                parsed.ecosystem,
            );
        }
        versions.insert(newest_ver, manifest);
    }
    let result = PreferredMetadata {
        metadata: PackageMetadata {
            name: name.to_owned(),
            description: None,
            license: None,
            homepage: None,
            modified: parsed.modified,
            dist_tags: parsed.dist_tags,
            versions,
            time: HashMap::new(),
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        },
        versions_complete: false,
        covered_ranges: vec![range_raw.to_owned()],
    };
    if !result.is_valid(name) {
        return full(
            raw_fallback,
            parsed_name,
            result.metadata.modified,
            result.metadata.dist_tags,
            parsed.description,
            parsed.time,
            parsed.downloads,
            parsed.distribution_mode,
            parsed.package_type,
            parsed.latest_version,
            parsed.ecosystem,
        );
    }
    Ok(result)
}

/// A package history read from the preferred or complete cache.
pub(super) struct CachedHistory<P> {
    pub(super) metadata: ResolutionMetadata<P>,
    facts: ProjectionFacts,
    is_partial_slice: bool,
}

impl<P: MetadataProjection> CachedHistory<P> {
    fn document(
        metadata: PackageMetadata,
        versions_complete: bool,
        covered_ranges: Vec<String>,
        source: Option<ProjectionSource>,
    ) -> Self {
        Self::document_arc(
            std::sync::Arc::new(metadata),
            versions_complete,
            covered_ranges,
            source,
        )
    }

    fn document_arc(
        metadata: std::sync::Arc<PackageMetadata>,
        versions_complete: bool,
        covered_ranges: Vec<String>,
        source: Option<ProjectionSource>,
    ) -> Self {
        let latest = metadata
            .dist_tags
            .get("latest")
            .filter(|latest| {
                versions_complete
                    || metadata
                        .versions
                        .get(*latest)
                        .is_some_and(|manifest| !manifest.is_deprecated())
            })
            .cloned();
        let covered_ranges = if versions_complete {
            Vec::new()
        } else {
            covered_ranges
        };
        let facts = ProjectionFacts {
            versions_complete,
            latest,
            covered_ranges,
        };
        let projection = source.and_then(|source| source.slot::<P>(facts.clone()));
        Self {
            metadata: ResolutionMetadata::Document {
                metadata,
                projection,
            },
            facts,
            is_partial_slice: false,
        }
    }

    fn projected(value: P, facts: ProjectionFacts, is_partial_slice: bool) -> Self {
        Self {
            metadata: ResolutionMetadata::Projected(value),
            facts,
            is_partial_slice,
        }
    }

    fn from_preferred(resolution: CachedResolution<PreferredMetadata, P>) -> Self {
        match resolution {
            CachedResolution::Document { value, source } => Self::document(
                value.metadata,
                value.versions_complete,
                value.covered_ranges,
                source,
            ),
            CachedResolution::Projected {
                value,
                facts,
                source,
            } => Self::projected(value, facts, source.is_none()),
        }
    }

    fn from_complete(resolution: CachedResolution<PackageMetadata, P>) -> Self {
        match resolution {
            CachedResolution::Document { value, source } => {
                Self::document(value, true, Vec::new(), source)
            }
            CachedResolution::Projected {
                value,
                facts,
                source,
            } => Self::projected(value, facts, source.is_none()),
        }
    }

    pub(super) fn covers(&self, range_raw: Option<&str>, accepts: &impl Fn(&str) -> bool) -> bool {
        self.facts.covers(range_raw, accepts)
    }

    pub(super) fn versions_complete(&self) -> bool {
        self.facts.versions_complete && !self.is_partial_slice
    }

    pub(super) fn with_timings(
        self,
        timings: PackageMetadataFetchTimings,
    ) -> TimedPreferredResolution<P> {
        let versions_complete = self.versions_complete();
        TimedPreferredResolution {
            metadata: self.metadata,
            timings,
            versions_complete,
            platform_metadata_complete: false,
        }
    }
}

impl ProjectionFacts {
    /// Whether the history can answer a range: complete histories answer any
    /// range, partial ones answer ranges matching their non-deprecated latest
    /// version or explicitly covered ranges.
    fn covers(&self, range_raw: Option<&str>, accepts: &impl Fn(&str) -> bool) -> bool {
        self.versions_complete
            || self.latest.as_deref().is_some_and(accepts)
            || range_raw.is_some_and(|raw| self.covered_ranges.iter().any(|r| r == raw))
    }
}

fn into_document_result(
    resolution: TimedPreferredResolution<NoProjection>,
) -> (TimedPackageMetadata, bool) {
    let versions_complete = resolution.versions_complete;
    let preferred = TimedPreferredMetadata::from(resolution);
    (preferred.fetched, versions_complete)
}

impl RegistryClient {
    pub(in crate::client) fn npm_preferred_metadata_cache_key(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_access_cache_key("npm-direct-preferred", name, access)
    }

    /// Read a valid preferred history. Resolver reads omit development
    /// dependencies and return the stored projection `P` when one is bound.
    pub(super) async fn read_preferred_cache_for_use<
        const RESOLVER: bool,
        P: MetadataProjection,
    >(
        &self,
        name: &str,
        key: &str,
    ) -> Option<CachedHistory<P>> {
        if !RESOLVER {
            let cached = self
                .read_metadata_cache_entry_as_async::<PreferredMetadata>(key)
                .await?;
            return cached.value.is_valid(name).then(|| {
                CachedHistory::document(
                    cached.value.metadata,
                    cached.value.versions_complete,
                    cached.value.covered_ranges,
                    None,
                )
            });
        }
        match self
            .read_metadata_cache_resolution_async::<ResolverPreferred, P>(key)
            .await?
            .value
        {
            CachedResolution::Projected {
                value,
                facts,
                source,
            } => Some(CachedHistory::projected(value, facts, source.is_none())),
            CachedResolution::Document { value, source } => {
                let preferred = PreferredMetadata::from(value);
                preferred.is_valid(name).then(|| {
                    CachedHistory::document(
                        preferred.metadata,
                        preferred.versions_complete,
                        preferred.covered_ranges,
                        source,
                    )
                })
            }
        }
    }

    /// Read a complete history whose identity matches `name`. Resolver reads
    /// omit development dependencies and return the stored projection `P` when
    /// one is bound.
    pub(super) async fn read_complete_cache_for_use<const RESOLVER: bool, P: MetadataProjection>(
        &self,
        name: &str,
        key: &str,
    ) -> Option<CachedHistory<P>> {
        if !RESOLVER {
            let (metadata, _) = self.read_metadata_cache_async(key).await?;
            return batch_metadata_entry_matches_name(name, &metadata)
                .then(|| CachedHistory::document(metadata, true, Vec::new(), None));
        }
        match self
            .read_metadata_cache_resolution_async::<resolver_cache::ResolverMetadata, P>(key)
            .await?
            .value
        {
            CachedResolution::Projected {
                value,
                facts,
                source,
            } => Some(CachedHistory::projected(value, facts, source.is_none())),
            CachedResolution::Document { value, source } => {
                batch_metadata_entry_matches_name(name, &value.0)
                    .then(|| CachedHistory::document(value.0, true, Vec::new(), source))
            }
        }
    }

    /// Return preferred manifests with explicit completeness, or complete history when the
    /// preference cannot satisfy the caller. Complete-history consumers use the ordinary API.
    pub async fn get_npm_preferred_metadata_direct_with_timings<F>(
        &self,
        name: &str,
        accepts: F,
    ) -> Result<(TimedPackageMetadata, bool), LpmError>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.get_npm_preferred_metadata_with_cache_fields(name, accepts)
            .await
    }

    /// Return preferred metadata for dependency resolution.
    /// Cached results can omit development dependencies. The completeness flag
    /// describes version coverage, not field coverage. Callers that consume
    /// development dependencies must use the full-metadata API.
    pub async fn get_npm_preferred_metadata_for_resolution_with_timings<F>(
        &self,
        name: &str,
        accepts: F,
    ) -> Result<(TimedPackageMetadata, bool), LpmError>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let result = self
            .get_npm_preferred_resolution_metadata_with_timings(
                name,
                PublicNpmAccess::ANONYMOUS,
                accepts,
            )
            .await?;
        Ok((result.fetched, result.versions_complete))
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "preferred_metadata",
        skip_all
    )]
    async fn get_npm_preferred_metadata_with_cache_fields<F>(
        &self,
        name: &str,
        accepts: F,
    ) -> Result<(TimedPackageMetadata, bool), LpmError>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let accepts = Arc::new(accepts);
        self.with_npm_install_auth_fallback(
            name,
            PublicNpmAccess::ANONYMOUS,
            |access| {
                let accepts = Arc::clone(&accepts);
                Box::pin(async move {
                    self.get_npm_preferred_metadata_with_cache_fields_once(name, access, accepts)
                        .await
                })
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn get_npm_preferred_metadata_with_cache_fields_once<F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        accepts: Arc<F>,
    ) -> Result<(TimedPackageMetadata, bool), LpmError>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let cache_key = self.npm_preferred_metadata_cache_key(name, access);
        let mut timings = PackageMetadataFetchTimings::default();
        crate::timing::record_metadata_request(name);
        let read_start = std::time::Instant::now();
        let complete_key = self.npm_direct_metadata_cache_key(name, access);
        let flight_token = metadata_fetch_flight_token(&complete_key);
        if let Some(cached) = self
            .read_preferred_cache_for_use::<false, NoProjection>(name, &cache_key)
            .await
        {
            if cached.covers(None, &*accepts) {
                timings.cache_read_ms = read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                return Ok(into_document_result(cached.with_timings(timings)));
            }
            let cache_read_ms = read_start.elapsed().as_millis();
            let mut complete = self
                .get_npm_metadata_direct_inner(name, MetadataCachePolicy::UseFresh, access)
                .await?;
            complete.timings.cache_read_ms += cache_read_ms;
            self.invalidate_metadata_cache_key(&cache_key);
            return Ok((complete, true));
        }
        if let Some(cached) = self
            .read_complete_cache_for_use::<false, NoProjection>(name, &complete_key)
            .await
        {
            timings.cache_read_ms = read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            return Ok(into_document_result(cached.with_timings(timings)));
        }
        timings.cache_read_ms = read_start.elapsed().as_millis();
        crate::timing::record_metadata_cache_miss();
        self.fetch_npm_preferred_history_with_token::<_, false, NoProjection>(
            name,
            access,
            None,
            move |version: &str| accepts(version),
            timings,
            flight_token,
        )
        .await
        .map(into_document_result)
    }

    #[cfg(test)]
    pub(super) async fn fetch_npm_preferred_history<F, const RESOLVER: bool, P>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<String>,
        accepts: F,
        timings: PackageMetadataFetchTimings,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        F: Fn(&str) -> bool + Send + 'static,
        P: MetadataProjection,
    {
        let complete_key = self.npm_direct_metadata_cache_key(name, access);
        let token = metadata_fetch_flight_token(&complete_key);
        self.fetch_npm_preferred_history_inner::<F, RESOLVER, P>(
            name, access, range_raw, accepts, timings, token, true,
        )
        .await
    }

    /// Fetch preferred history after the caller has recorded the request and its cache miss.
    /// The flight re-checks history caches only when another concurrent flight ran.
    pub(super) async fn fetch_npm_preferred_history_with_token<F, const RESOLVER: bool, P>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<String>,
        accepts: F,
        timings: PackageMetadataFetchTimings,
        flight_token: MetadataFetchFlightToken,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        F: Fn(&str) -> bool + Send + 'static,
        P: MetadataProjection,
    {
        self.fetch_npm_preferred_history_inner::<F, RESOLVER, P>(
            name,
            access,
            range_raw,
            accepts,
            timings,
            flight_token,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_npm_preferred_history_inner<F, const RESOLVER: bool, P>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<String>,
        accepts: F,
        mut timings: PackageMetadataFetchTimings,
        flight_token: MetadataFetchFlightToken,
        force_recheck_disk: bool,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        F: Fn(&str) -> bool + Send + 'static,
        P: MetadataProjection,
    {
        let cache_key = self.npm_preferred_metadata_cache_key(name, access);
        let complete_key = self.npm_direct_metadata_cache_key(name, access);
        // Share the abbreviated-packument flight key with complete-history
        // callers so concurrent preferred and complete demand for the same
        // package coalesces onto a single HTTP request.
        let flight = flight_token.lock().await;
        if force_recheck_disk || flight.should_recheck_disk() {
            let coalesced_start = std::time::Instant::now();
            if let Some(cached) = self
                .read_preferred_cache_for_use::<RESOLVER, P>(name, &cache_key)
                .await
                && cached.covers(range_raw.as_deref(), &accepts)
            {
                timings.cache_hit = true;
                timings.cache_read_ms += coalesced_start.elapsed().as_millis();
                return Ok(cached.with_timings(timings));
            }
            if let Some(cached) = self
                .read_complete_cache_for_use::<RESOLVER, P>(name, &complete_key)
                .await
            {
                timings.cache_hit = true;
                timings.cache_read_ms += coalesced_start.elapsed().as_millis();
                return Ok(cached.with_timings(timings));
            }
            timings.cache_read_ms += coalesced_start.elapsed().as_millis();
        }
        // If a sibling or earlier selective range fetch already downloaded the
        // full raw packument body in this process, promote it to complete
        // history from RAM with zero second HTTP GET.
        let complete_memory_key = self.direct_metadata_memory_cache_key(&complete_key);
        if let Some(promoted) = self
            .materialize_selective_raw_body_if_present::<P>(
                name,
                &complete_key,
                &complete_memory_key,
            )
            .await?
        {
            timings.add_attempt(&promoted.timings);
            return Ok(TimedPreferredResolution {
                metadata: promoted.metadata,
                timings,
                versions_complete: true,
                platform_metadata_complete: false,
            });
        }
        let validator_start = std::time::Instant::now();
        // Only send a stale partial preferred ETag when that cached record
        // actually covers `accepts`; otherwise a 304 would miss and force a
        // second unconditional GET. Fall back to the complete-history
        // validator (which covers every version) or an unconditional fetch.
        let (preferred_validator, complete_validator) = match (
            self.existing_cache_path(&cache_key),
            self.existing_cache_path(&complete_key),
        ) {
            (None, None) => (None, None),
            (preferred_path, complete_path) => {
                let target_name = name.to_owned();
                tokio::task::spawn_blocking(move || {
                    let preferred = preferred_path.and_then(|path| {
                        read_stale_preferred_validator_and_coverage(&path, &target_name)
                    });
                    let complete =
                        complete_path.and_then(|path| Self::read_cache_validator_path(&path));
                    (preferred, complete)
                })
                .await
                .unwrap_or((None, None))
            }
        };
        let (validator, revalidates_complete) = match preferred_validator {
            Some((validator, coverage)) if coverage.covers(range_raw.as_deref(), &accepts) => {
                (Some(validator), false)
            }
            _ => (complete_validator, true),
        };
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        let url = super::npm_packument_url(&self.npm_registry_url, name);
        let rpc_start = std::time::Instant::now();
        let result = async {
            let request = self
                .npm_registry_get(&url, "application/vnd.npm.install-v1+json", access)
                .await?;
            let request = Self::apply_cached_etag(request, validator.as_ref());
            let http_start = std::time::Instant::now();
            let mut response = self
                .send_package_metadata_request_with_npmrc_auth(request, access.auth())
                .await?;
            timings.http_ms = http_start.elapsed().as_millis();
            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                let cache_start = std::time::Instant::now();
                let revalidated = if revalidates_complete {
                    if RESOLVER {
                        self.cached_resolution_after_304_with_view::<PackageMetadata, resolver_cache::ResolverMetadata, P>(
                            &complete_key,
                            &response,
                            validator.as_ref(),
                            |view| view.0,
                            |metadata| batch_metadata_entry_matches_name(name, metadata),
                            |facts| facts.versions_complete,
                        )
                        .await
                    } else {
                        self.cached_resolution_after_304_with_view::<PackageMetadata, PackageMetadata, P>(
                            &complete_key,
                            &response,
                            validator.as_ref(),
                            std::convert::identity,
                            |metadata| batch_metadata_entry_matches_name(name, metadata),
                            |facts| facts.versions_complete,
                        )
                        .await
                    }
                    .map(|cached| CachedHistory::from_complete(cached.value))
                } else {
                    if RESOLVER {
                        self.cached_resolution_after_304_with_view::<PreferredMetadata, ResolverPreferred, P>(
                            &cache_key,
                            &response,
                            validator.as_ref(),
                            PreferredMetadata::from,
                            |cached| cached.is_valid(name) && cached.covers(range_raw.as_deref(), &accepts),
                            |facts| facts.covers(range_raw.as_deref(), &accepts),
                        )
                        .await
                    } else {
                        self.cached_resolution_after_304_with_view::<PreferredMetadata, PreferredMetadata, P>(
                            &cache_key,
                            &response,
                            validator.as_ref(),
                            std::convert::identity,
                            |cached| cached.is_valid(name) && cached.covers(range_raw.as_deref(), &accepts),
                            |facts| facts.covers(range_raw.as_deref(), &accepts),
                        )
                        .await
                    }
                    .map(|cached| CachedHistory::from_preferred(cached.value))
                };
                if let Some(cached) = revalidated {
                    timings.not_modified = true;
                    timings.cache_after_304_ms = cache_start.elapsed().as_millis();
                    if Self::metadata_cache_directive(response.headers())
                        == super::super::cache::MetadataCacheDirective::NoStore
                    {
                        self.invalidate_metadata_cache_key(if revalidates_complete {
                            &cache_key
                        } else {
                            &complete_key
                        });
                    }
                    return Ok(cached.with_timings(timings));
                }
                timings.cache_after_304_ms = cache_start.elapsed().as_millis();
                let request = self
                    .npm_registry_get(&url, "application/vnd.npm.install-v1+json", access)
                    .await?;
                let http_start = std::time::Instant::now();
                response = self
                    .send_package_metadata_request_with_npmrc_auth(request, access.auth())
                    .await?;
                timings.http_ms += http_start.elapsed().as_millis();
            }
            let etag = Self::response_etag(&response);
            let directive = Self::metadata_cache_directive(response.headers());
            let selected_name = name.to_owned();
            // When refreshing an expired complete entry (`revalidates_complete
            // && validator.is_some()`), decode complete history on the 200
            // response so the on-disk complete entry is refreshed rather than
            // left stale behind a partial slice.
            let selected_range = if revalidates_complete && validator.is_some() {
                None
            } else {
                range_raw.clone()
            };
            let ((selected, stashed_raw), body) =
                super::super::body::parse_capped_metadata_with_timing_using(
                    response,
                    MAX_METADATA_BYTES,
                    &format!("preferred npm history {name}"),
                    move |bytes| {
                        let parsed = parse_preferred(
                            bytes,
                            &selected_name,
                            selected_range.as_deref(),
                            &accepts,
                        )?;
                        let stashed = (!parsed.versions_complete
                            && !parsed.covered_ranges.is_empty()
                            && bytes.len() <= super::super::state::SELECTIVE_RAW_BODY_MAX_BYTES)
                            .then(|| std::sync::Arc::<[u8]>::from(bytes));
                        Ok((parsed, stashed))
                    },
                )
                .await?;
            if !self.force_revalidate_metadata
                && let Some(raw_bytes) = stashed_raw
                && let Some(fresh_for) = directive
                    .local_freshness()
                    .filter(|duration| !duration.is_zero())
            {
                let mut cache = self
                    .selective_raw_bodies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.insert(super::super::state::SelectiveRawBodyEntry {
                    complete_key: complete_key.clone(),
                    etag: etag.clone(),
                    directive,
                    expires_at: std::time::Instant::now() + fresh_for,
                    bytes: raw_bytes,
                });
            }
            timings.body_read_ms = body.body_read_ms;
            timings.json_decode_ms = body.json_parse_ms;
            timings.body_bytes = body.body_bytes;
            let write_start = std::time::Instant::now();
            let (metadata, versions_complete, covered_ranges, written) =
                if directive == super::super::cache::MetadataCacheDirective::NoStore {
                    self.write_metadata_cache_with_directive(&cache_key, &selected, None, directive);
                    self.write_metadata_cache_with_directive(
                        &complete_key,
                        &selected.metadata,
                        None,
                        directive,
                    );
                    (
                        std::sync::Arc::new(selected.metadata),
                        selected.versions_complete,
                        selected.covered_ranges,
                        None,
                    )
                } else if selected.versions_complete {
                    self.invalidate_metadata_cache_key(&cache_key);
                    let (metadata, written) = self
                        .write_metadata_cache_entry_arc_async(
                            &complete_key,
                            std::sync::Arc::new(selected.metadata),
                            etag.as_deref(),
                            directive,
                            None,
                        )
                        .await?;
                    (metadata, true, Vec::new(), written)
                } else {
                    let metadata_arc = std::sync::Arc::new(selected.metadata);
                    let versions_complete = selected.versions_complete;
                    let covered_ranges = selected.covered_ranges;
                    let entry_arc = std::sync::Arc::new(PreferredMetadataArc {
                        metadata: std::sync::Arc::clone(&metadata_arc),
                        versions_complete,
                        covered_ranges: covered_ranges.clone(),
                    });
                    let (_entry, written) = self
                        .write_metadata_cache_entry_arc_async(
                            &cache_key,
                            entry_arc,
                            etag.as_deref(),
                            directive,
                            None,
                        )
                        .await?;
                    (metadata_arc, versions_complete, covered_ranges, written)
                };
            timings.cache_write_dispatch_ms = write_start.elapsed().as_millis();
            Ok(CachedHistory::<P>::document_arc(
                metadata,
                versions_complete,
                covered_ranges,
                written.and_then(|write| write.source),
            )
            .with_timings(timings))
        }
        .await;
        crate::timing::record_rpc(rpc_start.elapsed());
        result
    }

    /// Fetch complete direct npm history, answering from its stored projection
    /// `P` when present and returning the projection slot so callers can write
    /// or upgrade the projection (for example after hydrating release times).
    /// If an earlier selective range fetch in this process stashed a still-fresh
    /// raw packument body for `complete_key`, decode complete history from RAM,
    /// write the complete cache entry, and return it with zero HTTP traffic.
    pub(super) async fn materialize_selective_raw_body_if_present<P: MetadataProjection>(
        &self,
        name: &str,
        complete_key: &str,
        memory_cache_key: &str,
    ) -> Result<Option<TimedDirectResolution<P>>, LpmError> {
        let stashed_raw_body = (!self.force_revalidate_metadata)
            .then(|| {
                self.selective_raw_bodies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(complete_key)
            })
            .flatten();
        let Some(stashed) = stashed_raw_body else {
            return Ok(None);
        };
        let mut timings = PackageMetadataFetchTimings::default();
        let parse_start = std::time::Instant::now();
        let raw_bytes = stashed.bytes;
        let raw_len = raw_bytes.len() as u64;
        let parsed_res = tokio::task::spawn_blocking(move || {
            serde_json::from_slice::<resolver_cache::ResolverMetadata>(&raw_bytes)
                .map(|wrapped| wrapped.0)
        })
        .await;
        let Ok(Ok(metadata)) = parsed_res else {
            return Ok(None);
        };
        let Ok(metadata) =
            Self::validate_package_metadata_identity(name, metadata, "direct npm registry")
        else {
            return Ok(None);
        };
        timings.json_decode_ms = parse_start.elapsed().as_millis();
        timings.body_bytes = raw_len;
        let remaining = std::time::Duration::from_secs(
            stashed
                .expires_at
                .saturating_duration_since(std::time::Instant::now())
                .as_secs(),
        );
        let clamped_directive = match stashed.directive {
            super::super::cache::MetadataCacheDirective::StoreUntilStale { .. }
            | super::super::cache::MetadataCacheDirective::UnspecifiedUntilStale => {
                super::super::cache::MetadataCacheDirective::StoreUntilStale {
                    fresh_for: remaining,
                }
            }
            _ => super::super::cache::MetadataCacheDirective::Store {
                fresh_for: remaining,
            },
        };
        let cache_write_start = std::time::Instant::now();
        let (metadata, written) = self
            .write_metadata_cache_entry_arc_async(
                complete_key,
                std::sync::Arc::new(metadata),
                stashed.etag.as_deref(),
                clamped_directive,
                None,
            )
            .await?;
        timings.cache_write_dispatch_ms = cache_write_start.elapsed().as_millis();
        self.remember_metadata_for_command_arc(
            memory_cache_key,
            std::sync::Arc::clone(&metadata),
            remaining,
        );
        let facts = ProjectionFacts {
            versions_complete: true,
            latest: metadata.dist_tags.get("latest").cloned(),
            covered_ranges: Vec::new(),
        };
        let projection_slot = written
            .and_then(|write| write.source)
            .and_then(|source| source.slot::<P>(facts));
        Ok(Some(TimedDirectResolution {
            metadata: ResolutionMetadata::Document {
                metadata,
                projection: projection_slot.clone(),
            },
            projection_slot,
            timings,
            expired_within_window: false,
        }))
    }

    pub async fn get_npm_metadata_direct_resolution_with_timings<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        freshness: MetadataFreshness,
    ) -> Result<TimedDirectResolution<P>, LpmError> {
        self.with_npm_install_auth_fallback(
            name,
            access,
            |effective_access| {
                Box::pin(async move {
                    self.get_npm_metadata_direct_resolution_with_timings_once::<P>(
                        name,
                        effective_access,
                        freshness,
                    )
                    .await
                })
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn get_npm_metadata_direct_resolution_with_timings_once<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        freshness: MetadataFreshness,
    ) -> Result<TimedDirectResolution<P>, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_direct_metadata_cache_key(name, access);
        let memory_cache_key = self.direct_metadata_memory_cache_key(&cache_key);
        let mut timings = PackageMetadataFetchTimings::default();

        let cache_read_start = std::time::Instant::now();
        let flight_token = metadata_fetch_flight_token(&cache_key);
        let mut kept_by_window = None;
        if let Some((hit, freshness_state)) = self
            .read_direct_complete_resolution_under::<P>(name, &cache_key, freshness)
            .await
        {
            match freshness_state {
                crate::client::cache::ResolutionCacheFreshness::Fresh => {
                    timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                    timings.cache_hit = true;
                    crate::timing::record_metadata_cache_hit();
                    return Ok(TimedDirectResolution {
                        metadata: hit.0,
                        projection_slot: hit.1,
                        timings,
                        expired_within_window: false,
                    });
                }
                crate::client::cache::ResolutionCacheFreshness::ExpiredReleaseAge => {
                    kept_by_window = Some((hit, true));
                }
                crate::client::cache::ResolutionCacheFreshness::ExpiredPreferOffline => {
                    kept_by_window = Some((hit, false));
                }
            }
        }
        if let Some(cached) = self.read_metadata_memory_cache_arc(&memory_cache_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            return Ok(TimedDirectResolution {
                metadata: ResolutionMetadata::Document {
                    metadata: cached,
                    projection: None,
                },
                projection_slot: None,
                timings,
                expired_within_window: false,
            });
        }
        if let Some((hit, expired_within_window)) = kept_by_window {
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            if expired_within_window {
                crate::timing::record_metadata_expired_within_window_hit();
            }
            return Ok(TimedDirectResolution {
                metadata: hit.0,
                projection_slot: hit.1,
                timings,
                expired_within_window,
            });
        }
        timings.cache_read_ms = cache_read_start.elapsed().as_millis();
        crate::timing::record_metadata_cache_miss();

        let flight = flight_token.lock().await;
        if let Some(cached) = self.read_metadata_memory_cache_arc(&memory_cache_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            timings.cache_hit = true;
            return Ok(TimedDirectResolution {
                metadata: ResolutionMetadata::Document {
                    metadata: cached,
                    projection: None,
                },
                projection_slot: None,
                timings,
                expired_within_window: false,
            });
        }
        if flight.should_recheck_disk() {
            let coalesced_read_start = std::time::Instant::now();
            if let Some(hit) = self
                .read_direct_complete_resolution::<P>(name, &cache_key)
                .await
            {
                timings.cache_read_ms = timings
                    .cache_read_ms
                    .saturating_add(coalesced_read_start.elapsed().as_millis());
                timings.cache_hit = true;
                return Ok(TimedDirectResolution {
                    metadata: hit.0,
                    projection_slot: hit.1,
                    timings,
                    expired_within_window: false,
                });
            }
            timings.cache_read_ms = timings
                .cache_read_ms
                .saturating_add(coalesced_read_start.elapsed().as_millis());
        }

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        // Escalation fast path: if a selective partial parse for this package
        // already downloaded the raw packument body in this process, decode
        // complete history from the bounded RAM buffer without a second HTTP GET.
        if let Some(mut promoted) = match self
            .materialize_selective_raw_body_if_present::<P>(name, &cache_key, &memory_cache_key)
            .await
        {
            Ok(result) => result,
            Err(error) => return finish!(Err(error)),
        } {
            promoted.timings.add_attempt(&timings);
            return finish!(Ok(promoted));
        }

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);

        let npm_url = super::npm_packument_url(&self.npm_registry_url, name);
        let req = self
            .npm_registry_get(&npm_url, "application/vnd.npm.install-v1+json", access)
            .await?;
        let req = Self::apply_cached_etag(req, cache_validator.as_ref());
        let http_start = std::time::Instant::now();
        let mut response = match self
            .send_package_metadata_request_with_npmrc_auth(req, access.auth())
            .await
        {
            Ok(r) => {
                timings.http_ms = timings
                    .http_ms
                    .saturating_add(http_start.elapsed().as_millis());
                r
            }
            Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_resolution_after_304_with_view::<PackageMetadata, resolver_cache::ResolverMetadata, P>(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |view| view.0,
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                    |facts| facts.versions_complete,
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                let (metadata, projection_slot) = match cached.value {
                    CachedResolution::Projected {
                        value,
                        facts,
                        source,
                    } => (
                        ResolutionMetadata::Projected(value),
                        source.and_then(|s| s.slot::<P>(facts)),
                    ),
                    CachedResolution::Document { value, source } => {
                        let facts = ProjectionFacts {
                            versions_complete: true,
                            latest: value.dist_tags.get("latest").cloned(),
                            covered_ranges: Vec::new(),
                        };
                        let slot = source.and_then(|s| s.slot::<P>(facts));
                        (
                            ResolutionMetadata::Document {
                                metadata: std::sync::Arc::new(value),
                                projection: slot.clone(),
                            },
                            slot,
                        )
                    }
                };
                return finish!(Ok(TimedDirectResolution {
                    metadata,
                    projection_slot,
                    timings,
                    expired_within_window: false,
                }));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            timings.not_modified = false;
            let req = self
                .npm_registry_get(&npm_url, "application/vnd.npm.install-v1+json", access)
                .await?;
            let retry_http_start = std::time::Instant::now();
            response = match self
                .send_package_metadata_request_with_npmrc_auth(req, access.auth())
                .await
            {
                Ok(r) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(retry_http_start.elapsed().as_millis());
                    r
                }
                Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
            };
        }

        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (metadata, body_timings) = match parse_capped_metadata_with_timing::<
            resolver_cache::ResolverMetadata,
        >(
            response, &format!("get_npm_metadata_direct {name}")
        )
        .await
        {
            Ok((parsed, body_timings)) => (parsed.0, body_timings),
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "direct npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        timings.body_read_ms = body_timings.body_read_ms;
        timings.json_decode_ms = body_timings.json_parse_ms;
        timings.body_bytes = body_timings.body_bytes;
        let cache_write_start = std::time::Instant::now();
        let (metadata, written) = match self
            .write_metadata_cache_entry_arc_async(
                &cache_key,
                std::sync::Arc::new(metadata),
                etag.as_deref(),
                cache_directive,
                None,
            )
            .await
        {
            Ok(result) => result,
            Err(error) => return finish!(Err(error)),
        };
        timings.cache_write_dispatch_ms = cache_write_start.elapsed().as_millis();
        self.remember_metadata_for_command_arc(
            &memory_cache_key,
            std::sync::Arc::clone(&metadata),
            cache_directive.local_freshness().unwrap_or_default(),
        );
        let facts = ProjectionFacts {
            versions_complete: true,
            latest: metadata.dist_tags.get("latest").cloned(),
            covered_ranges: Vec::new(),
        };
        let projection_slot = written
            .and_then(|write| write.source)
            .and_then(|source| source.slot::<P>(facts));
        finish!(Ok(TimedDirectResolution {
            metadata: ResolutionMetadata::Document {
                metadata,
                projection: projection_slot.clone(),
            },
            projection_slot,
            timings,
            expired_within_window: false,
        }))
    }

    async fn read_direct_complete_resolution<P: MetadataProjection>(
        &self,
        name: &str,
        key: &str,
    ) -> Option<(ResolutionMetadata<P>, Option<ProjectionSlot>)> {
        let cached = self
            .read_metadata_cache_resolution_async::<resolver_cache::ResolverMetadata, P>(key)
            .await?;
        Self::direct_complete_resolution(name, cached.value)
    }

    /// [`Self::read_direct_complete_resolution`] under `freshness`.
    async fn read_direct_complete_resolution_under<P: MetadataProjection>(
        &self,
        name: &str,
        key: &str,
        freshness: MetadataFreshness,
    ) -> Option<(
        (ResolutionMetadata<P>, Option<ProjectionSlot>),
        crate::client::cache::ResolutionCacheFreshness,
    )> {
        let (cached, state) = self
            .read_metadata_cache_resolution_under_async::<resolver_cache::ResolverMetadata, P>(
                key, freshness,
            )
            .await?;
        Some((Self::direct_complete_resolution(name, cached)?, state))
    }

    fn direct_complete_resolution<P: MetadataProjection>(
        name: &str,
        cached: CachedResolution<resolver_cache::ResolverMetadata, P>,
    ) -> Option<(ResolutionMetadata<P>, Option<ProjectionSlot>)> {
        match cached {
            CachedResolution::Projected {
                value,
                facts,
                source,
            } => Some((
                ResolutionMetadata::Projected(value),
                source.and_then(|s| s.slot::<P>(facts)),
            )),
            CachedResolution::Document { value, source } => {
                batch_metadata_entry_matches_name(name, &value.0).then(|| {
                    let facts = ProjectionFacts {
                        versions_complete: true,
                        latest: value.0.dist_tags.get("latest").cloned(),
                        covered_ranges: Vec::new(),
                    };
                    let slot = source.and_then(|s| s.slot::<P>(facts));
                    (
                        ResolutionMetadata::Document {
                            metadata: std::sync::Arc::new(value.0),
                            projection: slot.clone(),
                        },
                        slot,
                    )
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolver_cache_reads_preserve_complete_metadata_for_other_consumers() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for complete in [false, true] {
            let server = MockServer::start().await;
            let mut body = history();
            for version in body["versions"].as_object_mut().unwrap().values_mut() {
                version["devDependencies"] = serde_json::json!({"build-tool": "^1.0.0"});
                version["engines"] = serde_json::json!({"node": ">=20"});
                version["scripts"] = serde_json::json!({"install": "node build.js"});
            }
            Mock::given(method("GET"))
                .and(path("/pkg"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(body)
                        .insert_header("Cache-Control", "max-age=300"),
                )
                .expect(1)
                .mount(&server)
                .await;
            let cache = tempfile::tempdir().unwrap();
            let client = preferred_test_client(&server, cache.path()).await;
            let (original, original_complete) = client
                .get_npm_preferred_metadata_direct_with_timings("pkg", move |_| !complete)
                .await
                .unwrap();
            assert_eq!(original_complete, complete);
            let (projected, projected_complete) = client
                .get_npm_preferred_metadata_for_resolution_with_timings("pkg", move |_| !complete)
                .await
                .unwrap();
            assert!(projected.timings.cache_hit);
            assert_eq!(projected_complete, complete);
            for version in original.metadata.versions.values() {
                assert!(version.dev_dependencies.is_empty());
                assert_eq!(
                    version.engines.get("node").map(String::as_str),
                    Some(">=20")
                );
                assert_eq!(
                    version
                        .scripts
                        .as_ref()
                        .and_then(|scripts| scripts.get("install"))
                        .map(String::as_str),
                    Some("node build.js")
                );
            }
            assert_eq!(
                serde_json::to_value(projected.metadata).unwrap(),
                serde_json::to_value(&original.metadata).unwrap()
            );
            let (full, full_complete) = client
                .get_npm_preferred_metadata_direct_with_timings("pkg", move |_| !complete)
                .await
                .unwrap();
            assert!(full.timings.cache_hit);
            assert_eq!(full_complete, complete);
            assert_eq!(
                serde_json::to_value(full.metadata).unwrap(),
                serde_json::to_value(original.metadata).unwrap()
            );
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn resolver_cache_revalidation_omits_development_dependencies_and_preserves_runtime_fields()
     {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let mut body = history();
        body["versions"]["2.0.0"]["devDependencies"] = serde_json::json!({"build-tool": "^1.0.0"});
        body["versions"]["2.0.0"]["engines"] = serde_json::json!({"node": ">=20"});
        let initial = Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(body)
                    .insert_header("Cache-Control", "max-age=300")
                    .insert_header("ETag", "\"initial\""),
            )
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        client
            .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
            .await
            .unwrap();
        drop(initial);
        let key = client.npm_preferred_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
        let cache_path = client.cache_path(&key).unwrap();
        std::fs::set_times(
            &cache_path,
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
        )
        .unwrap();
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .and(header("If-None-Match", "\"initial\""))
            .respond_with(
                ResponseTemplate::new(304)
                    .insert_header("Cache-Control", "max-age=120")
                    .insert_header("ETag", "\"updated\""),
            )
            .expect(1)
            .mount(&server)
            .await;
        let (revalidated, _) = client
            .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(revalidated.timings.not_modified);
        assert!(!revalidated.timings.cache_hit);
        let (projected, _) = client
            .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(projected.timings.cache_hit);
        assert!(
            projected.metadata.versions["2.0.0"]
                .dev_dependencies
                .is_empty()
        );
        assert_eq!(
            projected.metadata.versions["2.0.0"]
                .engines
                .get("node")
                .map(String::as_str),
            Some(">=20")
        );
        let (full, _) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(full.timings.cache_hit);
        assert!(full.metadata.versions["2.0.0"].dev_dependencies.is_empty());
        assert_eq!(
            full.metadata.versions["2.0.0"]
                .engines
                .get("node")
                .map(String::as_str),
            Some(">=20")
        );
    }

    #[tokio::test]
    async fn resolver_cache_refetches_truncated_or_mismatched_records() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for complete in [false, true] {
            for truncated in [false, true] {
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path("/pkg"))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_json(history())
                            .insert_header("Cache-Control", "max-age=300"),
                    )
                    .expect(2)
                    .mount(&server)
                    .await;
                let cache = tempfile::tempdir().unwrap();
                let client = preferred_test_client(&server, cache.path()).await;
                let (mut original, _) = client
                    .get_npm_preferred_metadata_direct_with_timings("pkg", move |_| !complete)
                    .await
                    .unwrap();
                let key = if complete {
                    client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS)
                } else {
                    client.npm_preferred_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS)
                };
                let cache_path = client.cache_path(&key).unwrap();
                let expiry = std::fs::metadata(&cache_path).unwrap().modified().unwrap();
                let mut bytes = std::fs::read(&cache_path).unwrap();
                if truncated {
                    bytes.truncate(bytes.len() / 2);
                } else {
                    original.metadata.name = "other".to_owned();
                    let body_offset = bytes
                        .iter()
                        .enumerate()
                        .filter(|(_, byte)| **byte == b'\n')
                        .nth(2)
                        .unwrap()
                        .0
                        + 1;
                    bytes.truncate(body_offset);
                    let payload = if complete {
                        rmp_serde::to_vec_named(&original.metadata).unwrap()
                    } else {
                        rmp_serde::to_vec_named(&PreferredMetadata {
                            metadata: original.metadata,
                            versions_complete: false,
                            covered_ranges: Vec::new(),
                        })
                        .unwrap()
                    };
                    bytes.extend(payload);
                }
                std::fs::write(&cache_path, bytes).unwrap();
                std::fs::set_times(&cache_path, std::fs::FileTimes::new().set_modified(expiry))
                    .unwrap();
                let (refetched, actual_complete) = client
                    .get_npm_preferred_metadata_for_resolution_with_timings("pkg", move |_| {
                        !complete
                    })
                    .await
                    .unwrap();
                assert!(!refetched.timings.cache_hit);
                assert_eq!(refetched.metadata.name, "pkg");
                assert_eq!(actual_complete, complete);
                server.verify().await;
            }
        }
    }

    #[test]
    fn preferred_projection_preserves_latest_preference_and_newest_stable_summary() {
        let body = br#"{"name":"pkg","versions":{"1.0.0":{"name":"pkg","version":"1.0.0"},"2.0.0":false,"3.0.0":{"name":"pkg","version":"3.0.0"},"4.0.0-beta.1":42},"dist-tags":{"latest":"1.0.0"}}"#;
        let selected = parse_preferred(body, "pkg", None, &|version| version == "1.0.0").unwrap();
        assert!(!selected.versions_complete);
        assert_eq!(selected.metadata.versions.len(), 2);
        assert!(selected.metadata.versions.contains_key("1.0.0"));
        assert!(selected.metadata.versions.contains_key("3.0.0"));
    }

    #[test]
    fn preferred_selection_preserves_order_independence_and_escaped_version_keys() {
        for records in [
            r#""1.0.0":{"name":"pkg","version":"1.0.0"},"\u0032.0.0":{"name":"pkg","version":"2.0.0"},"3.0.0":{"name":"pkg","version":"3.0.0"}"#,
            r#""3.0.0":{"name":"pkg","version":"3.0.0"},"\u0032.0.0":{"name":"pkg","version":"2.0.0"},"1.0.0":{"name":"pkg","version":"1.0.0"}"#,
        ] {
            let body = format!(
                r#"{{"name":"pkg","dist-tags":{{"latest":"2.0.0"}},"versions":{{{records}}}}}"#
            );
            let selected = parse_preferred(body.as_bytes(), "pkg", None, &|_| true).unwrap();
            assert!(!selected.versions_complete);
            assert_eq!(selected.metadata.versions.len(), 2);
            assert!(selected.metadata.versions.contains_key("2.0.0"));
            assert!(selected.metadata.versions.contains_key("3.0.0"));
        }
    }

    #[test]
    fn nonmatching_latest_reuses_the_body_as_complete_history() {
        let body = br#"{"name":"pkg","dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{"name":"pkg","version":"1.0.0"},"2.0.0":{"name":"pkg","version":"2.0.0"}}}"#;
        let selected = parse_preferred(body, "pkg", None, &|_| false).unwrap();
        assert!(selected.versions_complete);
        assert_eq!(selected.metadata.versions.len(), 2);
    }

    #[test]
    fn complete_fallback_rejects_mismatched_manifest_identity() {
        for tags in [r#"{"latest":"2.0.0"}"#, r#"{}"#] {
            let body = format!(
                r#"{{"name":"pkg","dist-tags":{tags},"versions":{{"1.0.0":{{"name":"other","version":"1.0.0"}}}}}}"#
            );
            assert!(parse_preferred(body.as_bytes(), "pkg", None, &|_| false).is_err());
        }
    }

    #[test]
    fn preferred_projection_accepts_empty_history_without_versions() {
        let parsed = parse_preferred(br#"{"name":"pkg"}"#, "pkg", None, &|_| true).unwrap();
        assert!(parsed.versions_complete);
        assert!(parsed.metadata.versions.is_empty());
    }
    /// Fetch `pkg`'s abbreviated document once so it is cached with a
    /// five-minute lifetime, then move its last validation `validated_ago`
    /// into the past (negative means into the future). Returns a client with
    /// empty in-memory caches.
    async fn cache_direct_document_validated(
        server: &wiremock::MockServer,
        cache: &std::path::Path,
        validated_ago: i64,
    ) -> RegistryClient {
        preferred_test_client(server, cache)
            .await
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .expect("the first fetch caches the document");
        let now = std::time::SystemTime::now();
        let validated_at = if validated_ago >= 0 {
            now - std::time::Duration::from_secs(validated_ago.unsigned_abs())
        } else {
            now + std::time::Duration::from_secs(validated_ago.unsigned_abs())
        };
        crate::client::cache::set_metadata_cache_validation_time(cache, validated_at);
        preferred_test_client(server, cache).await
    }

    async fn mount_cacheable_history(server: &wiremock::MockServer) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(history())
                    .insert_header("etag", "\"pkg-1\"")
                    .insert_header("Cache-Control", "max-age=300"),
            )
            .mount(server)
            .await;
    }

    async fn requests_for_pkg(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/pkg")
            .count()
    }

    #[tokio::test]
    async fn an_expired_direct_document_validated_within_the_window_answers_without_a_request() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
            )
            .await
            .unwrap();

        assert!(resolved.expired_within_window);
        assert!(resolved.timings.cache_hit);
        assert_eq!(
            requests_for_pkg(&server).await,
            1,
            "only the first fetch reached the registry"
        );
    }

    #[tokio::test]
    async fn an_expired_direct_document_validated_before_the_window_goes_back_to_the_registry() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(3600)),
            )
            .await
            .unwrap();

        assert!(!resolved.expired_within_window);
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    #[tokio::test]
    async fn the_window_counts_from_when_a_shared_cache_could_first_have_served_the_answer() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 3_500).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(3_600)),
            )
            .await
            .unwrap();

        assert!(
            !resolved.expired_within_window,
            "validated 3,500 s ago with a 300 s lifetime, it may show the registry 3,800 s ago"
        );
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    #[tokio::test]
    async fn a_window_hit_stays_out_of_the_registry_lifetime_caches() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;
        client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
            )
            .await
            .unwrap();

        let current = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .unwrap();

        assert!(!current.expired_within_window);
        assert_eq!(
            requests_for_pkg(&server).await,
            2,
            "a reader without the window asks the registry even after a window hit"
        );
    }

    #[tokio::test]
    async fn prefer_offline_serves_expired_direct_document_within_cap_without_release_age_flag() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600)
            .await
            .with_prefer_offline(true);

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .unwrap();

        assert!(
            !resolved.expired_within_window,
            "prefer-offline must not set the release-age expired_within_window flag"
        );
        assert!(resolved.timings.cache_hit);
        assert_eq!(
            requests_for_pkg(&server).await,
            1,
            "expired cache within 24h must answer without a network round trip"
        );

        // `get_npm_metadata_direct_with_timings` (`UseFresh`) also reuses the entry.
        let direct = client
            .get_npm_metadata_direct_with_timings("pkg")
            .await
            .unwrap();
        assert!(direct.timings.cache_hit);
        assert_eq!(requests_for_pkg(&server).await, 1);

        // Explicit `revalidate_*` must still hit the registry under `--prefer-offline`.
        client
            .revalidate_npm_metadata_direct_with_timings("pkg")
            .await
            .unwrap();
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    #[tokio::test]
    async fn prefer_offline_fetches_when_expired_document_exceeds_staleness_cap() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 25 * 3600)
            .await
            .with_prefer_offline(true);

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .unwrap();

        assert!(!resolved.expired_within_window);
        assert!(!resolved.timings.cache_hit);
        assert_eq!(
            requests_for_pkg(&server).await,
            2,
            "entries older than the 24h prefer-offline cap must revalidate"
        );
    }

    #[tokio::test]
    async fn prefer_offline_reuses_latest_only_cache_and_skips_stale_resolver_view() {
        let server = wiremock::MockServer::start().await;
        let latest_doc = serde_json::json!({
            "name": "pkg",
            "version": "1.2.3",
            "dist": {
                "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.2.3.tgz",
                "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            }
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/pkg/latest"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(&latest_doc)
                    .insert_header("cache-control", "public, max-age=300"),
            )
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let seed_client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true);
        let seeded = seed_client
            .try_get_npm_latest_resolution_with_timings::<NoProjection, _>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap()
            .expect("latest resolution must succeed");
        assert!(!seeded.timings.cache_hit);

        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
        crate::set_metadata_cache_validation_time(cache.path(), two_hours_ago);

        // Fresh client against the same disk cache ensures no in-memory state from seeding.
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);
        assert!(
            client
                .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
                .await
                .is_none(),
            "entries usable under prefer-offline must not trigger stale-wave prefetch"
        );

        let latest_hit = client
            .try_get_npm_latest_resolution_with_timings::<NoProjection, _>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap()
            .expect("cached /latest hit");
        assert!(latest_hit.timings.cache_hit);

        let pref_hit = client
            .get_npm_preferred_resolution_with_timings::<NoProjection, _>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap();
        assert!(pref_hit.timings.cache_hit);

        let latest_requests = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|req| req.url.path() == "/pkg/latest")
            .count();
        assert_eq!(
            latest_requests, 1,
            "expired /latest cache within 24h must answer without extra HTTP GETs"
        );
    }

    #[tokio::test]
    async fn prefer_offline_caches_stale_hits_in_command_memory_and_prefers_revalidated_memory() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let base_client = cache_direct_document_validated(&server, cache.path(), 2 * 3600)
            .await
            .with_prefer_offline(true)
            .clone_with_metadata_memory_cache();

        // First read populates command-scoped memory cache with a non-zero remaining window.
        let first = base_client
            .get_npm_metadata_direct_with_timings("pkg")
            .await
            .unwrap();
        assert!(first.timings.cache_hit);
        assert!(
            base_client
                .npm_metadata_memory_cache("pkg", &crate::UpstreamRoute::NpmDirect)
                .is_some(),
            "stale-accepted prefer-offline hits must populate the command memory cache"
        );

        // Detaching via with_prefer_offline(false) must not expose the stale memory entry.
        let strict_sibling = base_client.clone_with_config().with_prefer_offline(false);
        assert!(
            strict_sibling
                .npm_metadata_memory_cache("pkg", &crate::UpstreamRoute::NpmDirect)
                .is_none(),
            "disabling prefer-offline must detach shared command memory caches"
        );

        // Zero staleness window must disable prefer_offline() cleanly.
        let zero_client = base_client
            .clone_with_config()
            .with_prefer_offline_max_staleness(Some(std::time::Duration::ZERO));
        assert!(!zero_client.prefer_offline());
    }

    #[tokio::test]
    async fn prefer_offline_forbids_no_cache_must_revalidate_and_non_utf8_cache_control() {
        for (label, header_val) in [
            (
                "no-cache",
                reqwest::header::HeaderValue::from_static("no-cache"),
            ),
            (
                "must-revalidate",
                reqwest::header::HeaderValue::from_static("public, max-age=300, must-revalidate"),
            ),
            (
                "non-utf8",
                reqwest::header::HeaderValue::from_bytes(b"public, \xff").unwrap(),
            ),
        ] {
            let server = wiremock::MockServer::start().await;
            let body = serde_json::json!({
                "name": "pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "pkg",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        }
                    }
                }
            });
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/pkg"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .set_body_json(&body)
                        .insert_header(reqwest::header::CACHE_CONTROL, header_val),
                )
                .mount(&server)
                .await;

            let cache = tempfile::tempdir().unwrap();
            let client = RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache.path().to_path_buf()))
                .with_synchronous_cache_writes(true)
                .with_prefer_offline(true);

            client
                .get_npm_metadata_direct_with_timings("pkg")
                .await
                .unwrap();

            // Expire file mtime past TTL while keeping validation within 24h if any existed.
            let two_hours_ago =
                std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
            for path in cache_files(cache.path()) {
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_modified(two_hours_ago).unwrap();
            }

            let second = client
                .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                    "pkg",
                    PublicNpmAccess::ANONYMOUS,
                    MetadataFreshness::Registry,
                )
                .await
                .unwrap();
            assert!(
                !second.timings.cache_hit,
                "{label}: prefer-offline must not reuse cache entry when stale reuse is forbidden"
            );
            assert_eq!(requests_for_pkg(&server).await, 2, "{label}");
        }
    }

    #[tokio::test]
    async fn prefer_offline_revalidate_direct_full_handles_304_not_modified() {
        let server = wiremock::MockServer::start().await;
        let full_doc = serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z" },
            "versions": {
                "1.0.0": {
                    "name": "pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    }
                }
            }
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/pkg"))
            .respond_with(move |req: &wiremock::Request| {
                if req
                    .headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    == Some("\"full-v1\"")
                {
                    wiremock::ResponseTemplate::new(304)
                        .insert_header("etag", "\"full-v1\"")
                        .insert_header("cache-control", "public, max-age=300")
                } else {
                    wiremock::ResponseTemplate::new(200)
                        .set_body_json(&full_doc)
                        .insert_header("etag", "\"full-v1\"")
                        .insert_header("cache-control", "public, max-age=300")
                }
            })
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);

        let initial = client.get_npm_metadata_direct_full("pkg").await.unwrap();
        assert_eq!(initial.name, "pkg");

        // Revalidation sends If-None-Match and must handle 304 without failing JSON parse.
        let revalidated = client
            .revalidate_npm_metadata_direct_full("pkg")
            .await
            .unwrap();
        assert_eq!(revalidated.name, "pkg");
        assert!(revalidated.versions.contains_key("1.0.0"));
    }

    #[tokio::test]
    async fn prefer_offline_stale_invalidation_drops_entries_past_24h_and_no_cache() {
        let server = wiremock::MockServer::start().await;
        let version_doc = serde_json::json!({
            "name": "pkg",
            "version": "1.0.0",
            "dist": {
                "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            }
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/pkg/1.0.0"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(&version_doc)
                    .insert_header("cache-control", "public, max-age=300"),
            )
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);

        client
            .get_npm_selected_version_with_timings(
                "pkg",
                "1.0.0",
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await
            .0
            .unwrap();

        // Within 24h: selective invalidation preserves the exact-version entry.
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
        crate::set_metadata_cache_validation_time(cache.path(), two_hours_ago);
        client.invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
            &crate::UpstreamRoute::NpmDirect,
            "pkg",
            Some("1.0.0"),
        );
        let (within_cap, _) = client
            .get_npm_selected_version_with_timings(
                "pkg",
                "1.0.0",
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await;
        assert!(within_cap.unwrap().timings.cache_hit);

        // Past 24h: selective invalidation clears the exact-version entry so dlx revalidates.
        let past_cap = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3600);
        crate::set_metadata_cache_validation_time(cache.path(), past_cap);
        client.invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
            &crate::UpstreamRoute::NpmDirect,
            "pkg",
            Some("1.0.0"),
        );
        let (after_cap, _) = client
            .get_npm_selected_version_with_timings(
                "pkg",
                "1.0.0",
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await;
        assert!(!after_cap.unwrap().timings.cache_hit);

        // `no-cache` entry is always invalidated by selective stale invalidation even when recent.
        let nc_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/nc-pkg/1.0.0"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "name": "nc-pkg",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://registry.npmjs.org/nc-pkg/-/nc-pkg-1.0.0.tgz",
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        }
                    }))
                    .insert_header("cache-control", "no-cache"),
            )
            .mount(&nc_server)
            .await;
        let nc_cache = tempfile::tempdir().unwrap();
        let nc_client = RegistryClient::new()
            .with_npm_registry_url(nc_server.uri())
            .with_cache_dir(Some(nc_cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);
        nc_client
            .get_npm_selected_version_with_timings(
                "nc-pkg",
                "1.0.0",
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await
            .0
            .unwrap();
        nc_client.invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
            &crate::UpstreamRoute::NpmDirect,
            "nc-pkg",
            Some("1.0.0"),
        );
        let (nc_after, _) = nc_client
            .get_npm_selected_version_with_timings(
                "nc-pkg",
                "1.0.0",
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await;
        assert!(
            !nc_after.unwrap().timings.cache_hit,
            "selective stale invalidation must clear no-cache exact-version entries"
        );
    }

    #[tokio::test]
    async fn prefer_offline_revalidate_worker_falls_back_to_direct_npm_on_proxy_miss() {
        let worker = wiremock::MockServer::start().await;
        let direct = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/registry/pkg"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&worker)
            .await;
        mount_cacheable_history(&direct).await;

        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_base_url(worker.uri())
            .with_npm_registry_url(direct.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);

        let meta = client
            .revalidate_npm_metadata_routed("pkg", crate::UpstreamRoute::LpmWorker)
            .await
            .expect("Worker 404 must fall back to direct npm on revalidation");
        assert_eq!(meta.name, "pkg");
        assert_eq!(requests_for_pkg(&direct).await, 1);
    }

    #[tokio::test]
    async fn prefer_offline_filter_uncached_worker_names_skips_entries_within_24h() {
        let worker = wiremock::MockServer::start().await;
        let direct = wiremock::MockServer::start().await;
        let doc = serde_json::json!({
            "name": "cached-w",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "cached-w",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/cached-w/-/cached-w-1.0.0.tgz",
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    }
                }
            }
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/registry/cached-w"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(&doc)
                    .insert_header("cache-control", "public, max-age=300"),
            )
            .mount(&worker)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_base_url(worker.uri())
            .with_npm_registry_url(direct.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true)
            .with_prefer_offline(true);

        client.get_npm_package_metadata("cached-w").await.unwrap();
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
        crate::set_metadata_cache_validation_time(cache.path(), two_hours_ago);

        let uncached = client
            .filter_uncached_worker_names(vec!["cached-w".to_string(), "missing-w".to_string()])
            .await;
        assert_eq!(uncached, vec!["missing-w".to_string()]);
    }

    #[test]
    fn prefer_offline_non_utf8_cache_control_still_honors_no_store_on_sibling_header() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_bytes(b"public, \xff").unwrap(),
        );
        headers.append(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_static("no-store"),
        );
        assert_eq!(
            RegistryClient::metadata_cache_directive(&headers),
            crate::client::cache::MetadataCacheDirective::NoStore
        );
    }

    /// The cache files under `cache`, for tests that edit them.
    fn cache_files(cache: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut dirs = vec![cache.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }

    fn recorded_validation_ages(cache: &std::path::Path) -> Vec<Option<u64>> {
        cache_files(cache)
            .iter()
            .filter_map(|path| crate::client::cache::open_metadata_cache_entry(path))
            .map(|entry| {
                entry.header.validated_at.map(|validated_at| {
                    std::time::SystemTime::now()
                        .duration_since(validated_at)
                        .unwrap_or_default()
                        .as_secs()
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn a_cache_copied_without_its_file_times_still_shows_when_the_registry_validated_it() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 3 * 24 * 3600).await;
        for path in cache_files(cache.path()) {
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| {
                    file.set_times(
                        std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()),
                    )
                })
                .unwrap();
        }

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
            )
            .await
            .unwrap();

        assert!(
            !resolved.expired_within_window,
            "a copy dated now still holds a document validated three days ago"
        );
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    #[tokio::test]
    async fn an_entry_without_a_recorded_validation_never_answers_past_its_lifetime_and_gains_one_on_its_next_304()
     {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .and(header("if-none-match", "\"pkg-1\""))
            .respond_with(
                ResponseTemplate::new(304)
                    .insert_header("etag", "\"pkg-1\"")
                    .insert_header("Cache-Control", "max-age=300"),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;
        for path in cache_files(cache.path()) {
            let mut bytes = std::fs::read(&path).unwrap();
            let Some(after_magic) = bytes.strip_prefix(crate::client::cache::METADATA_CACHE_MAGIC)
            else {
                continue;
            };
            let line_end = after_magic.iter().position(|&byte| byte == b'\n').unwrap();
            let line = std::str::from_utf8(&after_magic[..line_end])
                .unwrap()
                .to_owned();
            let (fresh_for, _) = line.split_once(' ').unwrap();
            let start = crate::client::cache::METADATA_CACHE_MAGIC.len();
            bytes.splice(start..start + line_end, fresh_for.bytes());
            std::fs::write(&path, bytes).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| {
                    file.set_times(std::fs::FileTimes::new().set_modified(
                        std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
                    ))
                })
                .unwrap();
        }
        assert_eq!(recorded_validation_ages(cache.path()), [None]);

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
            )
            .await
            .unwrap();
        client.flush_pending_cache_writes().await;

        assert!(!resolved.expired_within_window);
        assert!(
            resolved.timings.not_modified,
            "the registry answered with a 304"
        );
        assert!(
            matches!(recorded_validation_ages(cache.path()).as_slice(), [Some(age)] if *age < 60),
            "the 304 rewrote the entry with its validation time: {:?}",
            recorded_validation_ages(cache.path())
        );
    }

    #[tokio::test]
    async fn a_304_records_that_the_registry_just_validated_the_entry() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .and(header("if-none-match", "\"pkg-1\""))
            .respond_with(
                ResponseTemplate::new(304)
                    .insert_header("etag", "\"pkg-1\"")
                    .insert_header("Cache-Control", "max-age=300"),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 24 * 3600).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .unwrap();
        client.flush_pending_cache_writes().await;

        assert!(resolved.timings.not_modified);
        assert!(
            matches!(recorded_validation_ages(cache.path()).as_slice(), [Some(age)] if *age < 60),
            "{:?}",
            recorded_validation_ages(cache.path())
        );
    }

    #[tokio::test]
    async fn the_window_never_answers_from_a_document_the_registry_says_to_revalidate() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        for cache_control in ["no-cache", "max-age=300, must-revalidate"] {
            let server = wiremock::MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/pkg"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(history())
                        .insert_header("etag", "\"pkg-1\"")
                        .insert_header("Cache-Control", cache_control),
                )
                .mount(&server)
                .await;
            let cache = tempfile::tempdir().unwrap();
            let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;

            let resolved = client
                .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                    "pkg",
                    PublicNpmAccess::ANONYMOUS,
                    MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
                )
                .await
                .unwrap();

            assert!(!resolved.expired_within_window, "{cache_control}");
            assert_eq!(requests_for_pkg(&server).await, 2, "{cache_control}");
        }
    }

    #[tokio::test]
    async fn registry_freshness_never_answers_from_an_expired_direct_document() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), 2 * 3600).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .unwrap();

        assert!(!resolved.expired_within_window);
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    #[tokio::test]
    async fn a_direct_document_whose_recorded_validation_lies_in_the_future_shows_nothing() {
        let server = wiremock::MockServer::start().await;
        mount_cacheable_history(&server).await;
        let cache = tempfile::tempdir().unwrap();
        let client = cache_direct_document_validated(&server, cache.path(), -2 * 24 * 3600).await;

        let resolved = client
            .get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::ValidatedWithin(std::time::Duration::from_secs(24 * 3600)),
            )
            .await
            .unwrap();

        assert!(!resolved.expired_within_window);
        assert_eq!(requests_for_pkg(&server).await, 2);
    }

    pub(super) async fn preferred_test_client(
        server: &wiremock::MockServer,
        cache: &std::path::Path,
    ) -> RegistryClient {
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.to_path_buf()))
            .with_synchronous_cache_writes(true)
    }

    pub(super) fn history() -> serde_json::Value {
        serde_json::json!({"name":"pkg","dist-tags":{"latest":"2.0.0"},"versions":{
            "1.0.0":{"name":"pkg","version":"1.0.0"},
            "2.0.0":{"name":"pkg","version":"2.0.0"}
        }})
    }

    #[tokio::test]
    async fn complete_preference_fallback_coalesces_concurrent_requests() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(history())
                    .set_delay(std::time::Duration::from_millis(30)),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let (first, second) = tokio::join!(
            client.get_npm_preferred_metadata_direct_with_timings("pkg", |_| false),
            client.get_npm_preferred_metadata_direct_with_timings("pkg", |_| false)
        );
        assert!(first.unwrap().1);
        assert!(second.unwrap().1);
        server.verify().await;
    }

    #[tokio::test]
    async fn no_store_complete_fallback_removes_the_preferred_validator() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(history())
                    .insert_header("Cache-Control", "no-store"),
            )
            .expect(2)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let key = client.npm_preferred_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
        let selected =
            parse_preferred(history().to_string().as_bytes(), "pkg", None, &|_| true).unwrap();
        client.write_metadata_cache_with_directive(
            &key,
            &selected,
            Some("\"old\""),
            super::super::super::cache::MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::ZERO,
            },
        );
        assert!(client.read_cache_validator(&key).is_some());
        let (_, complete) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| false)
            .await
            .unwrap();
        assert!(complete);
        assert!(client.read_cache_validator(&key).is_none());
        assert!(
            client
                .read_cache_validator(
                    &client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS)
                )
                .is_none()
        );
        client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| false)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert!(!requests[1].headers.contains_key("if-none-match"));
    }

    #[tokio::test]
    async fn preferred_cache_is_private_to_partial_consumers_and_invalidated_with_package() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(history()))
            .expect(3)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let (first, complete) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(!complete);
        assert_eq!(first.metadata.versions.len(), 1);
        let (cached, _) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(cached.timings.cache_hit);
        assert_eq!(
            client
                .get_npm_metadata_direct("pkg")
                .await
                .unwrap()
                .versions
                .len(),
            2
        );
        client.invalidate_metadata_cache("pkg");
        let (refetched, _) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(!refetched.timings.cache_hit);
    }

    #[tokio::test]
    async fn preferred_unusable_304_retries_without_claiming_revalidation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let calls = AtomicUsize::new(0);
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(move |_: &wiremock::Request| {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(304)
                } else {
                    ResponseTemplate::new(200).set_body_json(history())
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let (fetched, complete) = client
            .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(!complete);
        assert!(!fetched.timings.not_modified);
        assert!(fetched.timings.body_bytes > 0);
    }

    #[test]
    fn preferred_selective_parse_tolerates_nonstandard_optional_catalog_fields() {
        let raw = serde_json::json!({
            "name": "odd-pkg",
            "description": ["not", "a", "string"],
            "downloads": "many",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "odd-pkg",
                    "version": "1.0.0",
                    "dependencies": {}
                }
            }
        });
        let bytes = serde_json::to_vec(&raw).unwrap();
        let parsed = parse_preferred(&bytes, "odd-pkg", None, &|version| version == "1.0.0")
            .expect(
                "selective preferred parse must ignore unexpected types in unused top-level fields",
            );
        assert!(!parsed.versions_complete);
        assert!(parsed.metadata.versions.contains_key("1.0.0"));
    }

    #[test]
    fn preferred_single_pass_rejects_duplicate_dist_tags() {
        let raw = br#"{"name":"pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}},"dist-tags":{"latest":"9.9.9"}}"#;
        assert!(
            parse_preferred(raw, "pkg", None, &|_| true).is_err(),
            "duplicate top-level dist-tags key must be rejected"
        );
    }

    #[test]
    fn preferred_single_pass_delegates_null_versions_to_full_fallback() {
        let raw = br#"{"name":"pkg","dist-tags":{"latest":"1.0.0"},"versions":null}"#;
        let err = parse_preferred(raw, "pkg", None, &|_| true)
            .err()
            .expect("ResolverMetadata rejects versions: null");
        assert!(
            err.to_string().contains("cached package versions"),
            "SinglePassCatalog must delegate versions: null to full ResolverMetadata fallback, got: {err}"
        );
        let missing = br#"{"name":"pkg","dist-tags":{"latest":"1.0.0"}}"#;
        let parsed = parse_preferred(missing, "pkg", None, &|_| true)
            .expect("missing versions field should fall back cleanly");
        assert!(parsed.versions_complete);
        assert!(parsed.metadata.versions.is_empty());
    }

    #[test]
    fn preferred_single_version_envelope_seed_decodes_cached_preferred_entry() {
        use serde::de::DeserializeSeed as _;

        let envelope = serde_json::json!({
            "metadata": {
                "name": "pkg",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "2.0.0": {
                        "name": "pkg",
                        "version": "2.0.0",
                        "dist": {
                            "tarball": "https://registry.npmjs.org/pkg/-/pkg-2.0.0.tgz",
                            "integrity": "sha512-AAAA"
                        }
                    }
                }
            },
            "versions_complete": false
        });
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let mut de = serde_json::Deserializer::from_slice(&bytes);
        let seed = super::super::version_selection::PreferredSingleVersionPackumentSeed {
            expected_name: "pkg".to_string(),
            target_version: "2.0.0".to_string(),
        };
        let doc = seed.deserialize(&mut de).unwrap();
        assert_eq!(doc.name, "pkg");
        assert!(doc.versions.contains_key("2.0.0"));
    }

    #[test]
    fn parse_preferred_falls_back_to_complete_history_when_latest_is_deprecated() {
        let raw = serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "pkg", "version": "1.0.0", "dependencies": {} },
                "2.0.0": {
                    "name": "pkg",
                    "version": "2.0.0",
                    "deprecated": "use another package",
                    "dependencies": {}
                }
            }
        });
        let bytes = serde_json::to_vec(&raw).unwrap();
        let parsed = parse_preferred(&bytes, "pkg", None, &|_| true).unwrap();
        assert!(
            parsed.versions_complete,
            "deprecated latest must fall back to complete history instead of writing a deprecated-only partial record"
        );
        assert!(parsed.metadata.versions.contains_key("1.0.0"));
        assert!(parsed.metadata.versions.contains_key("2.0.0"));
    }

    #[test]
    fn preferred_metadata_covers_rejects_deprecated_latest_in_partial_record() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "2.0.0": {
                    "name": "pkg",
                    "version": "2.0.0",
                    "deprecated": "deprecated release",
                    "dependencies": {}
                }
            }
        }))
        .unwrap();
        let partial = PreferredMetadata {
            metadata: metadata.clone(),
            versions_complete: false,
            covered_ranges: Vec::new(),
        };
        assert!(
            !partial.covers(None, &|_| true),
            "partial preferred record whose latest is deprecated must not cover range queries"
        );
        let cached_history =
            CachedHistory::<NoProjection>::document(metadata, false, Vec::new(), None);
        assert!(
            !cached_history.covers(None, &|_| true),
            "CachedHistory built from a deprecated-only partial record must not cover range queries"
        );
    }

    #[test]
    fn selective_range_preferred_skips_prereleases_and_picks_highest_non_deprecated() {
        let raw = serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "7.0.0" },
            "versions": {
                "5.20.0": { "name": "pkg", "version": "5.20.0", "dependencies": {} },
                "5.22.0": { "name": "pkg", "version": "5.22.0", "dependencies": {} },
                "5.22.1": {
                    "name": "pkg",
                    "version": "5.22.1",
                    "deprecated": "broken patch",
                    "dependencies": {}
                },
                "5.23.0-dev.1": false,
                "6.0.0": false,
                "7.0.0": { "name": "pkg", "version": "7.0.0", "dependencies": {} }
            }
        });
        // Small valid packuments (< 256 KiB) store complete history on one GET
        // when `latest` does not match, avoiding a second GET for other majors.
        let small_valid = serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "7.0.0" },
            "versions": {
                "5.22.0": { "name": "pkg", "version": "5.22.0", "dependencies": {} },
                "6.0.0": { "name": "pkg", "version": "6.0.0", "dependencies": {} },
                "7.0.0": { "name": "pkg", "version": "7.0.0", "dependencies": {} }
            }
        });
        let small_bytes = serde_json::to_vec(&small_valid).unwrap();
        let small = parse_preferred(&small_bytes, "pkg", Some("^5.22.0"), &|version| {
            version == "5.22.0"
        })
        .unwrap();
        assert!(small.versions_complete);

        let bytes = serde_json::to_vec(&raw).unwrap();
        // Large packuments (simulated with threshold = 0) use selective decode
        // and never deserialize unreferenced poison entries.
        let parsed = parse_preferred_with_selective_min_bytes(
            &bytes,
            "pkg",
            Some("^5.22.0"),
            &|version| version == "5.22.0" || version == "5.22.1",
            0,
        )
        .unwrap();
        assert!(!parsed.versions_complete);
        assert_eq!(parsed.covered_ranges, vec!["^5.22.0".to_string()]);
        assert!(parsed.metadata.versions.contains_key("5.22.0"));
        assert!(parsed.metadata.versions.contains_key("7.0.0"));
        assert!(!parsed.metadata.versions.contains_key("5.22.1"));
        assert!(!parsed.metadata.versions.contains_key("5.20.0"));
        assert!(parsed.covers(Some("^5.22.0"), &|_| false));
        assert!(!parsed.covers(Some("^6.0.0"), &|_| false));
        assert!(parsed.covers(Some("^7.0.0"), &|v| v == "7.0.0"));
    }

    #[test]
    fn selective_range_preferred_falls_back_to_complete_when_all_matches_deprecated() {
        let raw = serde_json::json!({
            "name": "pkg",
            "dist-tags": { "latest": "7.0.0" },
            "versions": {
                "5.22.0": {
                    "name": "pkg",
                    "version": "5.22.0",
                    "deprecated": "old",
                    "dependencies": {}
                },
                "7.0.0": { "name": "pkg", "version": "7.0.0", "dependencies": {} }
            }
        });
        let bytes = serde_json::to_vec(&raw).unwrap();
        let parsed = parse_preferred_with_selective_min_bytes(
            &bytes,
            "pkg",
            Some("^5.22.0"),
            &|v| v == "5.22.0",
            0,
        )
        .unwrap();
        assert!(parsed.versions_complete);
        assert!(parsed.covered_ranges.is_empty());
        assert_eq!(parsed.metadata.versions.len(), 2);

        // Duplicate JSON version keys resolve last-wins identically to full HashMap parse.
        let dup_raw = br#"{"name":"pkg","dist-tags":{"latest":"7.0.0"},"versions":{"5.22.0":{"name":"pkg","version":"5.22.0","deprecated":"old","dependencies":{}},"5.22.0":{"name":"pkg","version":"5.22.0","dependencies":{}},"7.0.0":{"name":"pkg","version":"7.0.0","dependencies":{}}}}"#;
        let dup_parsed = parse_preferred_with_selective_min_bytes(
            dup_raw,
            "pkg",
            Some("^5.22.0"),
            &|v| v == "5.22.0",
            0,
        )
        .unwrap();
        assert!(!dup_parsed.versions_complete);
        assert!(!dup_parsed.metadata.versions["5.22.0"].is_deprecated());
    }

    #[tokio::test]
    async fn selective_raw_body_stash_serves_second_range_with_one_http_get_and_honors_invalidation()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Build a > 256 KiB packument with latest = 7.0.0 and older 5.x + 6.x versions.
        let mut versions = serde_json::Map::new();
        for minor in 0..1200u32 {
            let ver = format!("4.{minor}.0");
            versions.insert(
                ver.clone(),
                serde_json::json!({
                    "name": "big-pkg",
                    "version": ver,
                    "description": "padding-text-to-push-packument-well-over-256-kibibytes-threshold",
                    "dependencies": { "a": "^1.0.0", "b": "^2.0.0", "c": "^3.0.0" },
                    "dist": {
                        "tarball": format!("{}/big-pkg-{ver}.tgz", server.uri()),
                        "integrity": format!("sha512-pad-{minor}")
                    }
                }),
            );
        }
        for ver in ["5.22.0", "6.1.0", "7.0.0"] {
            versions.insert(
                ver.to_owned(),
                serde_json::json!({
                    "name": "big-pkg",
                    "version": ver,
                    "dependencies": {},
                    "dist": {
                        "tarball": format!("{}/big-pkg-{ver}.tgz", server.uri()),
                        "integrity": format!("sha512-{ver}")
                    }
                }),
            );
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "name": "big-pkg",
            "dist-tags": { "latest": "7.0.0" },
            "versions": versions
        }))
        .unwrap();
        assert!(body.len() >= SELECTIVE_RANGE_MIN_BYTES);

        // Sequential: `^5` (selective partial) followed by `^6` (escalates via stash) -> 1 GET.
        Mock::given(method("GET"))
            .and(path("/big-pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_raw(body.clone(), "application/json"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/big-pkg/latest"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()));
        let access = PublicNpmAccess::ANONYMOUS;

        let first = client
            .get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^5.0.0"),
                |v| v == "5.22.0",
            )
            .await
            .unwrap();
        assert!(!first.versions_complete);

        let second = client
            .get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^6.0.0"),
                |v| v == "6.1.0",
            )
            .await
            .unwrap();
        assert!(second.versions_complete);

        // Flush the async disk write from `second`, then verify a fresh client
        // immediately reading from disk sees the promoted complete entry as fresh
        // (sub-second remaining TTL must not exceed whole-second header fresh_for).
        client.flush_pending_cache_writes().await;
        let fresh_disk_client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()));
        let third = fresh_disk_client
            .get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^4.0.0"),
                |v| v == "4.1199.0",
            )
            .await
            .unwrap();
        assert!(third.versions_complete);
        server.verify().await;

        // Concurrent: `^5` and `^6` racing on a cold cache still issue only 1 GET.
        let server_conc = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/big-pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_raw(body.clone(), "application/json"),
            )
            .expect(1)
            .mount(&server_conc)
            .await;
        Mock::given(method("GET"))
            .and(path("/big-pkg/latest"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server_conc)
            .await;
        let cache_conc = tempfile::tempdir().unwrap();
        let client_conc = RegistryClient::new()
            .with_npm_registry_url(server_conc.uri())
            .with_cache_dir(Some(cache_conc.path().to_path_buf()));
        let (r5, r6) = tokio::join!(
            client_conc.get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^5.0.0"),
                |v| v == "5.22.0",
            ),
            client_conc.get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^6.0.0"),
                |v| v == "6.1.0",
            )
        );
        let (r5, r6) = (r5.unwrap(), r6.unwrap());
        assert!(r5.versions_complete || r6.versions_complete);
        server_conc.verify().await;

        // Invalidation evicts the stash and forces a fresh GET.
        let server2 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/big-pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_raw(body, "application/json"),
            )
            .expect(2)
            .mount(&server2)
            .await;
        Mock::given(method("GET"))
            .and(path("/big-pkg/latest"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server2)
            .await;
        let cache2 = tempfile::tempdir().unwrap();
        let client2 = RegistryClient::new()
            .with_npm_registry_url(server2.uri())
            .with_cache_dir(Some(cache2.path().to_path_buf()));
        let p1 = client2
            .get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^5.0.0"),
                |v| v == "5.22.0",
            )
            .await
            .unwrap();
        assert!(!p1.versions_complete);
        let complete_key = client2.npm_direct_metadata_cache_key("big-pkg", access);
        let pref_key = client2.npm_preferred_metadata_cache_key("big-pkg", access);
        client2.invalidate_metadata_cache_key(&complete_key);
        client2.invalidate_metadata_cache_key(&pref_key);
        let p2 = client2
            .get_npm_preferred_resolution_for_range_with_timings::<NoProjection, _>(
                "big-pkg",
                access,
                Some("^6.0.0"),
                |v| v == "6.1.0",
            )
            .await
            .unwrap();
        assert!(!p2.versions_complete);
        server2.verify().await;
    }

    #[tokio::test]
    async fn force_revalidate_metadata_revalidates_within_ttl_sends_etag_and_updates_disk_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_for_mock = Arc::clone(&phase);
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(move |req: &wiremock::Request| {
                let inm = req
                    .headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok());
                match phase_for_mock.load(Ordering::SeqCst) {
                    0 => ResponseTemplate::new(200)
                        .insert_header("etag", "\"v1\"")
                        .insert_header("cache-control", "public, max-age=300")
                        .set_body_json(serde_json::json!({
                            "name": "pkg",
                            "dist-tags": { "latest": "1.0.0" },
                            "versions": {
                                "1.0.0": { "name": "pkg", "version": "1.0.0", "dependencies": {} }
                            }
                        })),
                    1 => {
                        assert_eq!(inm, Some("\"v1\""));
                        ResponseTemplate::new(304)
                            .insert_header("etag", "\"v1\"")
                            .insert_header("cache-control", "public, max-age=300")
                    }
                    _ => {
                        assert_eq!(inm, Some("\"v1\""));
                        ResponseTemplate::new(200)
                            .insert_header("etag", "\"v2\"")
                            .insert_header("cache-control", "public, max-age=300")
                            .set_body_json(serde_json::json!({
                                "name": "pkg",
                                "dist-tags": { "latest": "1.1.0" },
                                "versions": {
                                    "1.0.0": { "name": "pkg", "version": "1.0.0", "dependencies": {} },
                                    "1.1.0": { "name": "pkg", "version": "1.1.0", "dependencies": {} }
                                }
                            }))
                    }
                }
            })
            .expect(3)
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let normal = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true);

        let initial = normal.get_npm_metadata_direct("pkg").await.unwrap();
        assert_eq!(
            initial.dist_tags.get("latest").map(String::as_str),
            Some("1.0.0")
        );

        // Within TTL, force-revalidate still sends conditional ETag and accepts 304.
        phase.store(1, Ordering::SeqCst);
        let revalidating = normal
            .clone_with_config()
            .with_force_revalidate_metadata(true);
        let revalidated = revalidating.get_npm_metadata_direct("pkg").await.unwrap();
        assert_eq!(
            revalidated.dist_tags.get("latest").map(String::as_str),
            Some("1.0.0")
        );

        // Once upstream publishes 1.1.0, force-revalidate fetches 1.1.0 and writes it to disk.
        phase.store(2, Ordering::SeqCst);
        let updated = revalidating.get_npm_metadata_direct("pkg").await.unwrap();
        assert_eq!(
            updated.dist_tags.get("latest").map(String::as_str),
            Some("1.1.0")
        );

        // Subsequent normal and --prefer-offline clients must observe 1.1.0 from disk with zero HTTP calls.
        let followup = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()));
        let from_cache = followup.get_npm_metadata_direct("pkg").await.unwrap();
        assert_eq!(
            from_cache.dist_tags.get("latest").map(String::as_str),
            Some("1.1.0")
        );
        let prefer_offline = followup.clone_with_config().with_prefer_offline(true);
        let from_prefer_offline = prefer_offline.get_npm_metadata_direct("pkg").await.unwrap();
        assert_eq!(
            from_prefer_offline
                .dist_tags
                .get("latest")
                .map(String::as_str),
            Some("1.1.0")
        );
        server.verify().await;
    }
}
