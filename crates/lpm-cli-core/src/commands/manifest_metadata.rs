pub(crate) mod graph;

use crate::json_stream::{BorrowedJsonKey, StrictIgnoredJson};
use lpm_common::{
    BoundedReadError, LpmError, LpmRoot, PackageInstanceId, with_shared_lock_readonly_fallback,
};
use lpm_lockfile::{LockedPackage, Lockfile};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

const MANIFEST_READ_PARALLEL_THRESHOLD: usize = 32;
const MANIFEST_READ_MAX_WORKERS: usize = 4;

fn manifest_read_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads =
            lpm_common::resources::effective_cpu_count().clamp(1, MANIFEST_READ_MAX_WORKERS);
        if threads <= 1 {
            return None;
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("lpm-manifest-meta-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ManifestMetadata {
    pub(crate) description: Option<String>,
    pub(crate) licenses: Vec<String>,
    pub(crate) homepage: Option<String>,
    pub(crate) repository: Option<String>,
    pub(crate) author: Option<String>,
}

impl ManifestMetadata {
    pub(crate) fn merge_missing_from(&mut self, other: &ManifestMetadata) {
        if self.description.is_none() {
            self.description = other.description.clone();
        }
        if self.homepage.is_none() {
            self.homepage = other.homepage.clone();
        }
        if self.repository.is_none() {
            self.repository = other.repository.clone();
        }
        if self.author.is_none() {
            self.author = other.author.clone();
        }
        if self.licenses.is_empty() {
            self.licenses = other.licenses.clone();
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct InstalledManifestInventory {
    metadata_by_instance: HashMap<PackageInstanceId, ManifestMetadata>,
    metadata_by_legacy_key: HashMap<String, ManifestMetadata>,
    platform_skipped_instances: HashSet<PackageInstanceId>,
    platform_skipped_legacy_keys: HashSet<String>,
}

impl InstalledManifestInventory {
    #[inline]
    pub(crate) fn get(&self, package: &LockedPackage) -> Option<&ManifestMetadata> {
        if let Some(id) = package.instance_id {
            return self.metadata_by_instance.get(&id);
        }
        self.metadata_by_legacy_key
            .get(&package_artifact_key(package))
    }

    #[inline]
    pub(crate) fn is_platform_skipped(&self, package: &LockedPackage) -> bool {
        if let Some(id) = package.instance_id {
            return self.platform_skipped_instances.contains(&id);
        }
        self.platform_skipped_legacy_keys
            .contains(&package_artifact_key(package))
    }

    #[inline]
    pub(crate) fn has_platform_skipped(&self) -> bool {
        !self.platform_skipped_instances.is_empty() || !self.platform_skipped_legacy_keys.is_empty()
    }
}

pub(crate) fn read_json_file(path: &Path) -> Result<Value, LpmError> {
    let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let object: serde_json::Map<String, Value> =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|e| {
            LpmError::PackageJson(format!("failed to parse JSON from {}: {e}", path.display()))
        })?;
    Ok(Value::Object(object))
}

pub(crate) fn extract_manifest_metadata(value: &Value) -> ManifestMetadata {
    extract_manifest_metadata_fields(
        value.get("description").and_then(Value::as_str),
        value.get("homepage").and_then(Value::as_str),
        value.get("repository"),
        value.get("author"),
        value.get("license"),
        value.get("licenses"),
    )
}

pub(crate) fn extract_manifest_metadata_from_registry(
    version: &lpm_registry::client::ManifestVersionMetadata,
) -> ManifestMetadata {
    extract_manifest_metadata_fields(
        version.description.as_deref(),
        version.homepage.as_deref(),
        version.repository.as_ref(),
        version.author.as_ref(),
        version.license.as_ref(),
        version.licenses.as_ref(),
    )
}

fn extract_manifest_metadata_fields(
    description: Option<&str>,
    homepage: Option<&str>,
    repository: Option<&Value>,
    author: Option<&Value>,
    license: Option<&Value>,
    licenses_field: Option<&Value>,
) -> ManifestMetadata {
    let description = description.filter(|s| !s.is_empty()).map(str::to_string);
    let homepage = homepage.filter(|s| !s.is_empty()).map(str::to_string);
    let repository = repository.and_then(extract_urlish);
    let author = author.and_then(extract_author);
    let mut licenses = Vec::new();
    if let Some(license) = license {
        collect_licenses(license, &mut licenses);
    }
    if let Some(license) = licenses_field {
        collect_licenses(license, &mut licenses);
    }
    licenses.sort();
    licenses.dedup();
    ManifestMetadata {
        description,
        licenses,
        homepage,
        repository,
        author,
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
enum PackageInventoryKey {
    Instance(PackageInstanceId),
    Legacy(String),
}

impl PackageInventoryKey {
    fn from_package(package: &LockedPackage) -> Self {
        match package.instance_id {
            Some(id) => Self::Instance(id),
            None => Self::Legacy(package_artifact_key(package)),
        }
    }
}

pub(crate) fn read_installed_manifest_metadata_with_graph(
    project_dir: &Path,
    lockfile: &Lockfile,
    indexes: &graph::PackageIndexes<'_>,
    roots: &[(String, usize, graph::PackageScope)],
    adjacency: &[Vec<usize>],
) -> Result<InstalledManifestInventory, LpmError> {
    read_installed_manifest_metadata_with_graph_filtered(
        project_dir,
        lockfile,
        indexes,
        roots,
        adjacency,
        None,
    )
}

pub(crate) fn read_installed_manifest_metadata_with_graph_filtered(
    project_dir: &Path,
    lockfile: &Lockfile,
    indexes: &graph::PackageIndexes<'_>,
    roots: &[(String, usize, graph::PackageScope)],
    adjacency: &[Vec<usize>],
    include_package: Option<&(dyn Fn(&LockedPackage) -> bool + Sync)>,
) -> Result<InstalledManifestInventory, LpmError> {
    let selected_indices: Option<Vec<usize>> = include_package.map(|pred| {
        lockfile
            .packages
            .iter()
            .enumerate()
            .filter_map(|(idx, pkg)| pred(pkg).then_some(idx))
            .collect()
    });
    if selected_indices.as_ref().is_some_and(Vec::is_empty) {
        return Ok(InstalledManifestInventory::default());
    }
    let root = LpmRoot::from_env()?;
    let lock_path = root.store_lock();
    let root_for_lock = root;
    with_shared_lock_readonly_fallback(lock_path, || {
        let baseline_index = lpm_store::V2BaselineIndex::for_project(project_dir, &root_for_lock);
        let store_version = lpm_store::StoreVersion::from_env();
        let store_links_roots = collect_store_links_roots(&root_for_lock);
        let packages = &lockfile.packages;
        let platform_skip_flags =
            platform_skipped_packages_with_adjacency(lockfile, roots, adjacency);
        let instance_baselines = super::audit::inventory::build_instance_baselines(
            project_dir,
            &baseline_index,
            lockfile,
        );
        let needed_for_paths: Option<Vec<bool>> = selected_indices.as_deref().map(|indices| {
            let mut needed = vec![false; packages.len()];
            let mut selected_keys: HashSet<PackageInventoryKey> =
                HashSet::with_capacity(indices.len());
            for &idx in indices {
                needed[idx] = true;
                selected_keys.insert(PackageInventoryKey::from_package(&packages[idx]));
            }
            // Include any package sharing a legacy PackageInventoryKey with a
            // selected package so its installed path resolves identically.
            for (idx, package) in packages.iter().enumerate() {
                if !needed[idx]
                    && package.instance_id.is_none()
                    && selected_keys.contains(&PackageInventoryKey::from_package(package))
                {
                    needed[idx] = true;
                }
            }
            let mut reverse_adj: Vec<Vec<usize>> = vec![Vec::new(); packages.len()];
            for (parent, children) in adjacency.iter().enumerate() {
                for &child in children {
                    reverse_adj[child].push(parent);
                }
            }
            let mut queue: VecDeque<usize> = needed
                .iter()
                .enumerate()
                .filter_map(|(idx, &flag)| flag.then_some(idx))
                .collect();
            while let Some(node) = queue.pop_front() {
                for &parent in &reverse_adj[node] {
                    if !needed[parent] {
                        needed[parent] = true;
                        queue.push_back(parent);
                    }
                }
            }
            needed
        });
        let installed_paths = installed_package_paths_with_roots_filtered(
            project_dir,
            lockfile,
            indexes,
            roots,
            &store_links_roots,
            None,
            needed_for_paths.as_deref(),
        )?;
        let manifest_cache = ManifestReadCache::new();

        let resolve_one = |package: &LockedPackage,
                           platform_skipped: bool|
         -> Result<PackageManifestOutcome, LpmError> {
            let package_key = PackageInventoryKey::from_package(package);
            if let Some(path) = installed_paths.get(&package_key) {
                if let Some(baseline) = baseline_index.lookup_by_package_dir(path)
                    && package
                        .integrity
                        .as_deref()
                        .is_some_and(|expected| expected != baseline.integrity)
                {
                    return Err(LpmError::Store(format!(
                        "installed package {}@{} has a different integrity than lpm.lock. Run `lpm install` to repair this project's dependencies",
                        package.name, package.version
                    )));
                }
                let manifest = path.join("package.json");
                match read_matching_manifest_metadata_cached(&manifest, package, &manifest_cache)? {
                    ManifestProbe::Match(metadata) => {
                        return Ok(PackageManifestOutcome::Metadata(package_key, metadata));
                    }
                    ManifestProbe::Missing | ManifestProbe::DifferentPackage { .. } => {
                        if store_version.uses_virtual_store() {
                            return Err(missing_installed_manifest(package, Some(&manifest)));
                        }
                    }
                }
            }
            let virtual_baseline = package
                .instance_id
                .and_then(|id| instance_baselines.get(&id).map(Arc::as_ref))
                .or_else(|| {
                    if package.instance_id.is_some() {
                        return None;
                    }
                    match package.integrity.as_deref() {
                        Some(integrity) => baseline_index.lookup_by_integrity(integrity),
                        None => baseline_index.lookup(&package.name, &package.version),
                    }
                });
            if let Some(baseline) = virtual_baseline {
                let manifest_path = baseline.package_dir.join("package.json");
                let metadata = read_required_manifest_metadata_cached(
                    &manifest_path,
                    package,
                    &manifest_cache,
                )?;
                return Ok(PackageManifestOutcome::Metadata(package_key, metadata));
            }

            if package.instance_id.is_some() && store_version.uses_virtual_store() {
                if platform_skipped {
                    return Ok(PackageManifestOutcome::PlatformSkipped(package_key));
                }
                return Err(missing_installed_manifest(package, None));
            }
            let project_manifest = node_modules_package_json(project_dir, &package.name);
            match read_matching_manifest_metadata_cached(
                &project_manifest,
                package,
                &manifest_cache,
            )? {
                ManifestProbe::Match(metadata) => {
                    return Ok(PackageManifestOutcome::Metadata(package_key, metadata));
                }
                ManifestProbe::Missing | ManifestProbe::DifferentPackage { .. } => {}
            }

            if store_version == lpm_store::StoreVersion::V1
                && let Some(baseline) =
                    lpm_store::find_installed_package_baseline_by_identity_indexed(
                        &baseline_index,
                        &root_for_lock,
                        &package.name,
                        &package.version,
                        package.integrity.as_deref(),
                    )
            {
                let manifest_path = baseline.package_dir.join("package.json");
                let metadata = read_required_manifest_metadata_cached(
                    &manifest_path,
                    package,
                    &manifest_cache,
                )?;
                return Ok(PackageManifestOutcome::Metadata(package_key, metadata));
            }

            if platform_skipped {
                return Ok(PackageManifestOutcome::PlatformSkipped(package_key));
            }

            Err(missing_installed_manifest(package, None))
        };

        let target_count = selected_indices.as_ref().map_or(packages.len(), Vec::len);
        let outcomes: Vec<Option<Result<PackageManifestOutcome, LpmError>>> = if target_count
            >= MANIFEST_READ_PARALLEL_THRESHOLD
            && let Some(pool) = manifest_read_pool()
        {
            use rayon::prelude::*;
            let failed = std::sync::atomic::AtomicBool::new(false);
            pool.install(|| match selected_indices.as_deref() {
                Some(indices) => indices
                    .par_iter()
                    .map(|&index| {
                        if failed.load(std::sync::atomic::Ordering::Acquire) {
                            return None;
                        }
                        let outcome = resolve_one(&packages[index], platform_skip_flags[index]);
                        if outcome.is_err() {
                            failed.store(true, std::sync::atomic::Ordering::Release);
                        }
                        Some(outcome)
                    })
                    .collect(),
                None => packages
                    .par_iter()
                    .zip(platform_skip_flags.par_iter())
                    .map(|(package, &platform_skipped)| {
                        if failed.load(std::sync::atomic::Ordering::Acquire) {
                            return None;
                        }
                        let outcome = resolve_one(package, platform_skipped);
                        if outcome.is_err() {
                            failed.store(true, std::sync::atomic::Ordering::Release);
                        }
                        Some(outcome)
                    })
                    .collect(),
            })
        } else {
            match selected_indices.as_deref() {
                Some(indices) => indices
                    .iter()
                    .map(|&index| Some(resolve_one(&packages[index], platform_skip_flags[index])))
                    .collect(),
                None => packages
                    .iter()
                    .zip(&platform_skip_flags)
                    .map(|(package, &platform_skipped)| {
                        Some(resolve_one(package, platform_skipped))
                    })
                    .collect(),
            }
        };

        let mut metadata_by_instance = HashMap::with_capacity(target_count);
        let mut metadata_by_legacy_key = HashMap::new();
        let mut platform_skipped_instances = HashSet::new();
        let mut platform_skipped_legacy_keys = HashSet::new();
        for (slot, outcome) in outcomes.into_iter().enumerate() {
            let index = selected_indices.as_deref().map_or(slot, |ids| ids[slot]);
            let outcome = match outcome {
                Some(outcome) => outcome?,
                None => resolve_one(&packages[index], platform_skip_flags[index])?,
            };
            match outcome {
                PackageManifestOutcome::Metadata(PackageInventoryKey::Instance(id), metadata) => {
                    metadata_by_instance.insert(id, metadata);
                }
                PackageManifestOutcome::Metadata(PackageInventoryKey::Legacy(key), metadata) => {
                    metadata_by_legacy_key.insert(key, metadata);
                }
                PackageManifestOutcome::PlatformSkipped(PackageInventoryKey::Instance(id)) => {
                    platform_skipped_instances.insert(id);
                }
                PackageManifestOutcome::PlatformSkipped(PackageInventoryKey::Legacy(key)) => {
                    platform_skipped_legacy_keys.insert(key);
                }
            }
        }
        Ok(InstalledManifestInventory {
            metadata_by_instance,
            metadata_by_legacy_key,
            platform_skipped_instances,
            platform_skipped_legacy_keys,
        })
    })
}

enum PackageManifestOutcome {
    Metadata(PackageInventoryKey, ManifestMetadata),
    PlatformSkipped(PackageInventoryKey),
}

struct ParsedManifestEntry {
    name: Option<String>,
    version: Option<String>,
    metadata: ManifestMetadata,
}

#[derive(Default)]
struct RawManifestFields {
    name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    homepage: Option<String>,
    repository: Option<String>,
    author: Option<String>,
    license: Vec<String>,
    licenses: Vec<String>,
}

impl RawManifestFields {
    fn into_parsed_entry(self) -> ParsedManifestEntry {
        let mut licenses = self.license;
        licenses.extend(self.licenses);
        licenses.sort();
        licenses.dedup();
        ParsedManifestEntry {
            name: self.name,
            version: self.version,
            metadata: ManifestMetadata {
                description: self.description.filter(|s| !s.is_empty()),
                licenses,
                homepage: self.homepage.filter(|s| !s.is_empty()),
                repository: self.repository.filter(|s| !s.is_empty()),
                author: self.author.filter(|s| !s.is_empty()),
            },
        }
    }
}

struct OptionalJsonString(Option<String>);

impl<'de> Deserialize<'de> for OptionalJsonString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StringVisitor;
        impl<'de> Visitor<'de> for StringVisitor {
            type Value = OptionalJsonString;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(Some(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(Some(v)))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(OptionalJsonString(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<BorrowedJsonKey<'de>, StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(OptionalJsonString(None))
            }
        }
        deserializer.deserialize_any(StringVisitor)
    }
}

struct StringOrFieldObject<const FIELD: char>(Option<String>);

impl<'de, const FIELD: char> Deserialize<'de> for StringOrFieldObject<FIELD> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let target_key = if FIELD == 'u' { "url" } else { "name" };
        struct FieldVisitor(&'static str);
        impl<'de> Visitor<'de> for FieldVisitor {
            type Value = Option<String>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or object")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok((!v.is_empty()).then(|| v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok((!v.is_empty()).then_some(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut found: Option<String> = None;
                while let Some(key) = map.next_key::<BorrowedJsonKey<'de>>()? {
                    if key.as_ref() == self.0 {
                        found = map
                            .next_value::<OptionalJsonString>()?
                            .0
                            .filter(|s| !s.is_empty());
                    } else {
                        let _ = map.next_value::<StrictIgnoredJson>()?;
                    }
                }
                Ok(found)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(None)
            }
        }
        deserializer
            .deserialize_any(FieldVisitor(target_key))
            .map(StringOrFieldObject)
    }
}

struct LicenseField(Vec<String>);

impl<'de> Deserialize<'de> for LicenseField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LicenseVisitor;
        impl<'de> Visitor<'de> for LicenseVisitor {
            type Value = LicenseField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a license string, object, or array")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                Ok(LicenseField(if trimmed.is_empty() {
                    Vec::new()
                } else {
                    vec![trimmed.to_owned()]
                }))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                // Outer Option tracks key presence so a non-string `"type"` shadows
                // `"name"` / `"url"` identically to `Value::get("type").or_else(...)`.
                let mut type_val: Option<Option<String>> = None;
                let mut name_val: Option<Option<String>> = None;
                let mut url_val: Option<Option<String>> = None;
                while let Some(key) = map.next_key::<BorrowedJsonKey<'de>>()? {
                    match key.as_ref() {
                        "type" => type_val = Some(map.next_value::<OptionalJsonString>()?.0),
                        "name" => name_val = Some(map.next_value::<OptionalJsonString>()?.0),
                        "url" => url_val = Some(map.next_value::<OptionalJsonString>()?.0),
                        _ => {
                            let _ = map.next_value::<StrictIgnoredJson>()?;
                        }
                    }
                }
                let picked = type_val.or(name_val).or(url_val).flatten().and_then(|s| {
                    let trimmed_len = s.trim().len();
                    if trimmed_len == 0 {
                        None
                    } else if trimmed_len == s.len() {
                        Some(s)
                    } else {
                        Some(s.trim().to_owned())
                    }
                });
                Ok(LicenseField(picked.into_iter().collect()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<LicenseField>()? {
                    out.extend(item.0);
                }
                Ok(LicenseField(out))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LicenseField(Vec::new()))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LicenseField(Vec::new()))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LicenseField(Vec::new()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LicenseField(Vec::new()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(LicenseField(Vec::new()))
            }
        }
        deserializer.deserialize_any(LicenseVisitor)
    }
}

impl<'de> Deserialize<'de> for RawManifestFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ManifestVisitor;
        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = RawManifestFields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawManifestFields::default())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(RawManifestFields::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = RawManifestFields::default();
                while let Some(key) = map.next_key::<BorrowedJsonKey<'de>>()? {
                    match key.as_ref() {
                        "name" => fields.name = map.next_value::<OptionalJsonString>()?.0,
                        "version" => fields.version = map.next_value::<OptionalJsonString>()?.0,
                        "description" => {
                            fields.description = map.next_value::<OptionalJsonString>()?.0
                        }
                        "homepage" => fields.homepage = map.next_value::<OptionalJsonString>()?.0,
                        "repository" => {
                            fields.repository = map.next_value::<StringOrFieldObject<'u'>>()?.0
                        }
                        "author" => fields.author = map.next_value::<StringOrFieldObject<'n'>>()?.0,
                        "license" => fields.license = map.next_value::<LicenseField>()?.0,
                        "licenses" => fields.licenses = map.next_value::<LicenseField>()?.0,
                        _ => {
                            let _: StrictIgnoredJson = map.next_value()?;
                        }
                    }
                }
                Ok(fields)
            }
        }
        deserializer.deserialize_any(ManifestVisitor)
    }
}

enum ManifestProbe {
    Missing,
    Match(ManifestMetadata),
    DifferentPackage {
        name: Option<String>,
        version: Option<String>,
    },
}

type ManifestReadCell = OnceLock<Result<Option<Arc<ParsedManifestEntry>>, String>>;
type ManifestReadCache = dashmap::DashMap<PathBuf, Arc<ManifestReadCell>>;

fn read_required_manifest_metadata_cached(
    path: &Path,
    package: &LockedPackage,
    cache: &ManifestReadCache,
) -> Result<ManifestMetadata, LpmError> {
    match read_matching_manifest_metadata_cached(path, package, cache)? {
        ManifestProbe::Match(metadata) => Ok(metadata),
        ManifestProbe::Missing => Err(missing_installed_manifest(package, Some(path))),
        ManifestProbe::DifferentPackage { name, version } => Err(mismatched_installed_manifest(
            package,
            path,
            name.as_deref(),
            version.as_deref(),
        )),
    }
}

fn read_matching_manifest_metadata_cached(
    path: &Path,
    package: &LockedPackage,
    cache: &ManifestReadCache,
) -> Result<ManifestProbe, LpmError> {
    let slot = if let Some(existing) = cache.get(path) {
        Arc::clone(existing.value())
    } else {
        Arc::clone(
            cache
                .entry(path.to_path_buf())
                .or_insert_with(|| Arc::new(OnceLock::new()))
                .value(),
        )
    };
    let parsed =
        slot.get_or_init(|| read_parsed_manifest_entry(path).map(|entry| entry.map(Arc::new)));
    match parsed {
        Ok(None) => Ok(ManifestProbe::Missing),
        Ok(Some(entry)) => {
            if entry.name.as_deref() == Some(package.name.as_str())
                && entry.version.as_deref() == Some(package.version.as_str())
            {
                Ok(ManifestProbe::Match(entry.metadata.clone()))
            } else {
                Ok(ManifestProbe::DifferentPackage {
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                })
            }
        }
        Err(message) => Err(LpmError::Store(message.clone())),
    }
}

fn read_parsed_manifest_entry(path: &Path) -> Result<Option<ParsedManifestEntry>, String> {
    let content = match lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((content, _)) => content,
        Err(BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(format!(
                "failed to read installed package manifest: {error}"
            ));
        }
    };
    let fields: RawManifestFields = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|error| {
            format!(
                "failed to parse installed package manifest {}: {error}",
                path.display()
            )
        })?;
    Ok(Some(fields.into_parsed_entry()))
}

pub(crate) fn package_metadata_key(package: &LockedPackage) -> String {
    if let Some(instance_id) = package.instance_id {
        return instance_id.to_string();
    }
    package_artifact_key(package)
}

pub(crate) fn package_artifact_key(package: &LockedPackage) -> String {
    let source = package.source.as_deref().unwrap_or("");
    let integrity = package.integrity.as_deref().unwrap_or("");
    let mut key = String::with_capacity(
        package.name.len() + package.version.len() + source.len() + integrity.len() + 3,
    );
    key.push_str(&package.name);
    key.push('\0');
    key.push_str(&package.version);
    key.push('\0');
    key.push_str(source);
    key.push('\0');
    key.push_str(integrity);
    key
}

fn collect_licenses(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.trim().to_string()),
        Value::Object(obj) => {
            if let Some(s) = obj
                .get("type")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(s.to_string());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_licenses(item, out);
            }
        }
        _ => {}
    }
}

fn extract_urlish(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Object(obj) => obj
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn extract_author(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Object(obj) => obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn node_modules_package_json(project_dir: &Path, name: &str) -> PathBuf {
    project_dir
        .join("node_modules")
        .join(name)
        .join("package.json")
}

fn missing_installed_manifest(package: &LockedPackage, path: Option<&Path>) -> LpmError {
    let location = path.map_or_else(
        || "in this project's linker graph".to_string(),
        |path| format!("at {}", path.display()),
    );
    LpmError::NotFound(format!(
        "installed package manifest for {}@{} was not found {location}. Run `lpm install` to repair this project's dependencies",
        package.name, package.version
    ))
}

fn mismatched_installed_manifest(
    package: &LockedPackage,
    path: &Path,
    actual_name: Option<&str>,
    actual_version: Option<&str>,
) -> LpmError {
    let actual_name = actual_name.unwrap_or("<missing name>");
    let actual_version = actual_version.unwrap_or("<missing version>");
    LpmError::Store(format!(
        "installed package manifest at {} identifies {actual_name}@{actual_version}, expected {}@{}. Run `lpm install` to repair this project's dependencies",
        path.display(),
        package.name,
        package.version
    ))
}

/// Which of `lockfile`'s packages install may leave off the current platform,
/// aligned with `lockfile.packages`: each optional package whose `os`,
/// `cpu` or `libc` excludes this platform or whose `libc` an older lockfile
/// may have lost ([`Lockfile::libc_may_be_missing`]), and each optional
/// package reachable only through one. Callers consult this only for a
/// package they can't find installed. A root dependency keeps a package reachable:
/// the lockfile's exact root resolutions name them, and a lockfile without
/// them falls back to `root_json`, the importer's `package.json`, read only
/// when some package is excluded. Without either, only packages whose own
/// `os`, `cpu` or `libc` excludes this platform count.
pub(crate) fn platform_skipped_package_flags(
    lockfile: &Lockfile,
    root_json: impl FnOnce() -> Option<Value>,
) -> Vec<bool> {
    let blocked = platform_blocked_packages(lockfile);
    if !blocked.contains(&true) {
        return blocked;
    }
    let indexes = graph::PackageIndexes::new(&lockfile.packages);
    let roots = match exact_root_indexes(lockfile, &indexes) {
        Some(roots) => roots,
        None => match root_json() {
            Some(root_json) => graph::selected_roots(&root_json, lockfile, &indexes)
                .into_iter()
                .map(|(_, index, _)| index)
                .collect(),
            None => return blocked,
        },
    };
    let adjacency = graph::package_adjacency(&lockfile.packages, &indexes);
    platform_skipped_from_blocked(lockfile, &adjacency, roots, blocked)
}

/// The rows the lockfile's root resolutions select, when every resolution
/// names an exact instance the lockfile holds.
fn exact_root_indexes(
    lockfile: &Lockfile,
    indexes: &graph::PackageIndexes<'_>,
) -> Option<Vec<usize>> {
    if lockfile.root_resolutions.is_empty() {
        return None;
    }
    lockfile
        .root_resolutions
        .values()
        .map(|resolution| {
            resolution
                .instance_id
                .and_then(|id| indexes.by_instance.get(&id).copied())
        })
        .collect()
}

fn platform_skipped_packages_with_adjacency(
    lockfile: &Lockfile,
    roots: &[(String, usize, graph::PackageScope)],
    adjacency: &[Vec<usize>],
) -> Vec<bool> {
    let blocked = platform_blocked_packages(lockfile);
    if !blocked.contains(&true) {
        return blocked;
    }
    platform_skipped_from_blocked(
        lockfile,
        adjacency,
        roots.iter().map(|(_, index, _)| *index),
        blocked,
    )
}

fn platform_blocked_packages(lockfile: &Lockfile) -> Vec<bool> {
    lockfile
        .packages
        .iter()
        .map(|package| {
            package.optional
                && (!locked_package_matches_current_platform(package)
                    || lockfile.libc_may_be_missing(package))
        })
        .collect()
}

fn platform_skipped_from_blocked(
    lockfile: &Lockfile,
    adjacency: &[Vec<usize>],
    roots: impl IntoIterator<Item = usize>,
    blocked: Vec<bool>,
) -> Vec<bool> {
    let packages = &lockfile.packages;
    let mut candidates = vec![false; packages.len()];
    let mut queue: VecDeque<_> = blocked
        .iter()
        .enumerate()
        .filter_map(|(index, blocked)| blocked.then_some(index))
        .collect();
    while let Some(index) = queue.pop_front() {
        if candidates[index] {
            continue;
        }
        candidates[index] = true;
        queue.extend(
            adjacency[index]
                .iter()
                .copied()
                .filter(|&child| packages[child].optional),
        );
    }
    let mut reachable = vec![false; packages.len()];
    queue.extend(roots);
    queue.extend(
        packages
            .iter()
            .enumerate()
            .filter_map(|(index, package)| (!package.optional).then_some(index)),
    );
    while let Some(index) = queue.pop_front() {
        if blocked[index] || reachable[index] {
            continue;
        }
        reachable[index] = true;
        queue.extend(adjacency[index].iter().copied());
    }
    for (candidate, reachable) in candidates.iter_mut().zip(reachable) {
        *candidate &= !reachable;
    }
    candidates
}

struct StoreLinksRoot {
    raw: PathBuf,
    canonical: Option<PathBuf>,
}

fn collect_store_links_roots(lpm_root: &LpmRoot) -> Vec<StoreLinksRoot> {
    [lpm_store::StoreVersion::V2, lpm_store::StoreVersion::V3]
        .into_iter()
        .map(|version| {
            let raw = lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, version)
                .paths()
                .links_root();
            let canonical = raw.canonicalize().ok();
            StoreLinksRoot { raw, canonical }
        })
        .collect()
}

/// If `path` lives inside a virtual-store link entry (`<links_root>/<key>/...`),
/// returns `<links_root>/<key>` so ancestor resolution stops inside the link
/// entry and never escapes into `~/.lpm`, `~/node_modules`, or `/node_modules`.
fn store_link_entry_root<'a>(
    path: &'a Path,
    store_links_roots: &[StoreLinksRoot],
) -> Option<&'a Path> {
    for root in store_links_roots {
        for base in [root.canonical.as_deref(), Some(root.raw.as_path())]
            .into_iter()
            .flatten()
        {
            for ancestor in path.ancestors() {
                if ancestor.parent() == Some(base) {
                    return Some(ancestor);
                }
            }
        }
    }
    // Structural fallback when a virtual store lives under a non-env-configured
    // root (`.../store/(v2|v3)/links/<key>/...`) or a project-local virtual store
    // (`.../node_modules/.lpm/<key>/...`).
    for ancestor in path.ancestors() {
        let Some(parent) = ancestor.parent() else {
            continue;
        };
        if parent.file_name() == Some(OsStr::new(".lpm"))
            && parent.parent().and_then(Path::file_name) == Some(OsStr::new("node_modules"))
        {
            let is_virtual_store_entry = ancestor
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| !name.starts_with('.') && name != "node_modules");
            if is_virtual_store_entry {
                return Some(ancestor);
            }
        }
        if parent.file_name() != Some(OsStr::new("links")) {
            continue;
        }
        let Some(version) = parent.parent() else {
            continue;
        };
        let is_vstore_version = matches!(
            version.file_name().and_then(OsStr::to_str),
            Some("v2" | "v3")
        );
        if is_vstore_version
            && version.parent().and_then(Path::file_name) == Some(OsStr::new("store"))
        {
            return Some(ancestor);
        }
    }
    None
}

pub(crate) fn installed_lockfile_paths(
    project_dir: &Path,
    lockfile: &Lockfile,
) -> Result<BTreeMap<String, PathBuf>, LpmError> {
    let root_json = read_json_file(&project_dir.join("package.json"))?;
    let indexes = graph::PackageIndexes::new(&lockfile.packages);
    let roots = graph::selected_roots(&root_json, lockfile, &indexes);
    let store_links_roots = LpmRoot::from_env()
        .map(|root| collect_store_links_roots(&root))
        .unwrap_or_default();
    let paths = installed_package_paths_with_roots(
        project_dir,
        lockfile,
        &indexes,
        &roots,
        &store_links_roots,
        None,
    )?;
    Ok(paths
        .into_iter()
        .map(|(key, path)| {
            let key_str = match key {
                PackageInventoryKey::Instance(id) => id.to_string(),
                PackageInventoryKey::Legacy(legacy) => legacy,
            };
            (key_str, path)
        })
        .collect())
}

struct SlotResolver<'a> {
    store_links_roots: &'a [StoreLinksRoot],
    /// Memoized `(directory -> (local_name -> canonical_slot))` including misses.
    slot_cache: HashMap<PathBuf, HashMap<String, Option<PathBuf>>>,
    /// Memoized check whether a directory path is a real directory (not a
    /// symlink/junction), allowing fast-path canonical resolution only when
    /// every intermediate component under a canonical root is a real directory.
    real_dir_cache: HashMap<PathBuf, bool>,
    validated_locals: HashSet<String>,
    scratch_path: PathBuf,
    probe_counter: Option<&'a mut usize>,
}

impl<'a> SlotResolver<'a> {
    fn new(store_links_roots: &'a [StoreLinksRoot], probe_counter: Option<&'a mut usize>) -> Self {
        Self {
            store_links_roots,
            slot_cache: HashMap::new(),
            real_dir_cache: HashMap::new(),
            validated_locals: HashSet::new(),
            scratch_path: PathBuf::with_capacity(256),
            probe_counter,
        }
    }

    fn is_real_directory(&mut self, path: &Path) -> bool {
        if let Some(&cached) = self.real_dir_cache.get(path) {
            return cached;
        }
        let is_real = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.is_symlink());
        self.real_dir_cache.insert(path.to_path_buf(), is_real);
        is_real
    }

    fn resolve_slot(&mut self, directory: &Path, local: &str) -> Result<Option<PathBuf>, LpmError> {
        if let Some(dir_cache) = self.slot_cache.get(directory)
            && let Some(cached) = dir_cache.get(local)
        {
            return Ok(cached.clone());
        }

        if !self.validated_locals.contains(local) {
            Lockfile::validate_package_name_and_version(local, "0.0.0")
                .map_err(|error| LpmError::Store(error.to_string()))?;
            self.validated_locals.insert(local.to_owned());
        }

        if let Some(counter) = self.probe_counter.as_deref_mut() {
            *counter += 1;
        }

        let resolved = self.resolve_slot_uncached(directory, local)?;
        self.slot_cache
            .entry(directory.to_path_buf())
            .or_default()
            .insert(local.to_owned(), resolved.clone());
        Ok(resolved)
    }

    fn resolve_slot_uncached(
        &mut self,
        directory: &Path,
        local: &str,
    ) -> Result<Option<PathBuf>, LpmError> {
        self.scratch_path.clear();
        self.scratch_path.push(directory);
        self.scratch_path.push("node_modules");
        self.scratch_path.push(local);

        match std::fs::read_link(&self.scratch_path) {
            Ok(target) => {
                if let Some(canonical) = self.try_canonicalize_vstore_target(&target) {
                    return Ok(Some(canonical));
                }
                Ok(Some(self.scratch_path.canonicalize()?))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => {
                // Not a symlink (or unreadable as link): inspect metadata directly.
                match std::fs::symlink_metadata(&self.scratch_path) {
                    Ok(meta) => {
                        if meta.is_dir()
                            && !meta.is_symlink()
                            && self.is_canonical_real_slot(directory, local)
                        {
                            return Ok(Some(self.scratch_path.clone()));
                        }
                        Ok(Some(self.scratch_path.canonicalize()?))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(error.into()),
                }
            }
        }
    }

    fn try_canonicalize_vstore_target(&mut self, target: &Path) -> Option<PathBuf> {
        let resolved_target: std::borrow::Cow<'_, Path> = if target.is_absolute() {
            if target
                .components()
                .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
            {
                return None;
            }
            std::borrow::Cow::Borrowed(target)
        } else {
            let parent = self.scratch_path.parent()?;
            let mut normalized = PathBuf::new();
            for component in parent.join(target).components() {
                match component {
                    Component::CurDir => {}
                    Component::ParentDir => {
                        if !normalized.pop() {
                            return None;
                        }
                    }
                    other => normalized.push(other.as_os_str()),
                }
            }
            std::borrow::Cow::Owned(normalized)
        };
        let (canonical_root, rel) = self.store_links_roots.iter().find_map(|root| {
            let canonical_root = root.canonical.as_deref()?;
            if let Ok(rel) = resolved_target.strip_prefix(canonical_root) {
                return Some((canonical_root, rel));
            }
            let rel = resolved_target.strip_prefix(&root.raw).ok()?;
            Some((canonical_root, rel))
        })?;
        // Verify every intermediate and final component under `canonical_root`
        // is a real directory (not a symlink or junction); otherwise fall back
        // to `canonicalize()` so ancestor walks inspect the real target tree.
        // Only cache shared intermediate components; unique leaf package dirs
        // are already memoized by `slot_cache`.
        let mut probe =
            PathBuf::with_capacity(canonical_root.as_os_str().len() + rel.as_os_str().len() + 1);
        probe.push(canonical_root);
        let mut components = rel.components().peekable();
        let mut saw_component = false;
        while let Some(component) = components.next() {
            let Component::Normal(segment) = component else {
                return None;
            };
            probe.push(segment);
            saw_component = true;
            let is_real = if components.peek().is_some() {
                self.is_real_directory(&probe)
            } else {
                std::fs::symlink_metadata(&probe).is_ok_and(|m| m.is_dir() && !m.is_symlink())
            };
            if !is_real {
                return None;
            }
        }
        saw_component.then_some(probe)
    }

    fn is_canonical_real_slot(&mut self, directory: &Path, local: &str) -> bool {
        let mut nm_path = PathBuf::with_capacity(directory.as_os_str().len() + local.len() + 16);
        nm_path.push(directory);
        nm_path.push("node_modules");
        if !self.is_real_directory(&nm_path) {
            return false;
        }
        if let Some((scope, _)) = local.split_once('/') {
            nm_path.push(scope);
            return self.is_real_directory(&nm_path);
        }
        true
    }
}

fn installed_package_paths_with_roots(
    project_dir: &Path,
    lockfile: &Lockfile,
    indexes: &graph::PackageIndexes<'_>,
    roots: &[(String, usize, graph::PackageScope)],
    store_links_roots: &[StoreLinksRoot],
    probe_counter: Option<&mut usize>,
) -> Result<HashMap<PackageInventoryKey, PathBuf>, LpmError> {
    installed_package_paths_with_roots_filtered(
        project_dir,
        lockfile,
        indexes,
        roots,
        store_links_roots,
        probe_counter,
        None,
    )
}

fn installed_package_paths_with_roots_filtered(
    project_dir: &Path,
    lockfile: &Lockfile,
    indexes: &graph::PackageIndexes<'_>,
    roots: &[(String, usize, graph::PackageScope)],
    store_links_roots: &[StoreLinksRoot],
    probe_counter: Option<&mut usize>,
    needed_nodes: Option<&[bool]>,
) -> Result<HashMap<PackageInventoryKey, PathBuf>, LpmError> {
    let project_dir = project_dir.canonicalize()?;
    let mut resolver = SlotResolver::new(store_links_roots, probe_counter);
    let mut paths = HashMap::with_capacity(lockfile.packages.len());
    let mut queued_indexes = vec![false; lockfile.packages.len()];
    let mut queued_keys: HashSet<PackageInventoryKey> =
        HashSet::with_capacity(lockfile.packages.len());
    let mut pending = VecDeque::with_capacity(roots.len());

    for (local, index, _) in roots {
        if needed_nodes.is_some_and(|mask| !mask[*index]) {
            continue;
        }
        if queued_indexes[*index] {
            continue;
        }
        let key = PackageInventoryKey::from_package(&lockfile.packages[*index]);
        if queued_keys.contains(&key) {
            continue;
        }
        if let Some(path) = resolver.resolve_slot(&project_dir, local)? {
            queued_indexes[*index] = true;
            queued_keys.insert(key);
            pending.push_back((*index, path));
        }
    }

    while let Some((index, path)) = pending.pop_front() {
        let package = &lockfile.packages[index];
        let key = PackageInventoryKey::from_package(package);
        if paths.contains_key(&key) {
            continue;
        }
        paths.insert(key, path.clone());

        let under_project = path.starts_with(&project_dir);
        let stop_boundary: Option<&Path> = if under_project {
            Some(project_dir.as_path())
        } else {
            store_link_entry_root(&path, store_links_roots)
        };

        for (local, target_index) in graph::package_targets(package, indexes) {
            if needed_nodes.is_some_and(|mask| !mask[target_index]) {
                continue;
            }
            if queued_indexes[target_index] {
                continue;
            }
            let target_key = PackageInventoryKey::from_package(&lockfile.packages[target_index]);
            if queued_keys.contains(&target_key) {
                queued_indexes[target_index] = true;
                continue;
            }

            let mut resolved = None;
            for directory in path.ancestors() {
                if directory.file_name() != Some(OsStr::new("node_modules"))
                    && let Some(candidate) = resolver.resolve_slot(directory, local)?
                {
                    resolved = Some(candidate);
                    break;
                }
                if stop_boundary.is_some_and(|stop| directory == stop) {
                    break;
                }
            }
            if resolved.is_none() && !under_project {
                resolved = resolver.resolve_slot(&project_dir, local)?;
            }
            if let Some(target_path) = resolved {
                queued_indexes[target_index] = true;
                queued_keys.insert(target_key);
                pending.push_back((target_index, target_path));
            }
        }
    }
    Ok(paths)
}

fn locked_package_matches_current_platform(package: &LockedPackage) -> bool {
    if package.os.is_empty() && package.cpu.is_empty() && package.libc.is_empty() {
        return true;
    }
    lpm_resolver::is_platform_compatible_values(
        package.os.iter().map(String::as_str),
        package.cpu.iter().map(String::as_str),
        package.libc.iter().map(String::as_str),
    )
}

pub(crate) fn license_expression_from_list(licenses: &[String]) -> String {
    if licenses.is_empty() {
        return "NOASSERTION".to_string();
    }
    if licenses.len() == 1 {
        return licenses[0].clone();
    }
    licenses
        .iter()
        .map(|license| {
            if license.contains(char::is_whitespace) {
                format!("({license})")
            } else {
                license.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform_skipped_test_flags(packages: Vec<LockedPackage>) -> Vec<bool> {
        let lockfile = Lockfile {
            packages,
            ..Lockfile::new()
        };
        platform_skipped_package_flags(&lockfile, || Some(serde_json::json!({})))
    }

    fn instance(n: u8) -> lpm_common::PackageInstanceId {
        lpm_common::PackageInstanceId::parse(&format!("{n:064x}")).unwrap()
    }

    fn wasm_only_parent_of_runtime() -> (LockedPackage, LockedPackage) {
        let mut wasm = locked_package("wasm-only", true);
        wasm.instance_id = Some(instance(1));
        wasm.cpu = vec!["wasm32".to_string()];
        wasm.dependencies = vec!["runtime@1.0.0".to_string()];
        wasm.dependency_targets =
            std::collections::BTreeMap::from([("runtime".to_string(), instance(2))]);
        let mut runtime = locked_package("runtime", true);
        runtime.instance_id = Some(instance(2));
        (wasm, runtime)
    }

    #[test]
    fn platform_skip_keeps_an_exact_root_reachable_without_reading_the_manifest() {
        let (wasm, runtime) = wasm_only_parent_of_runtime();
        let lockfile = Lockfile {
            packages: vec![wasm, runtime],
            root_resolutions: std::collections::BTreeMap::from([(
                "runtime".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance(2)),
                    ..Default::default()
                },
            )]),
            ..Lockfile::new()
        };

        let skipped = platform_skipped_package_flags(&lockfile, || {
            panic!("exact root resolutions need no package.json")
        });

        assert_eq!(skipped, [true, false]);
    }

    #[test]
    fn platform_skip_without_known_roots_exempts_only_packages_that_exclude_this_platform() {
        let (wasm, runtime) = wasm_only_parent_of_runtime();
        let lockfile = Lockfile {
            packages: vec![wasm, runtime],
            ..Lockfile::new()
        };

        let skipped = platform_skipped_package_flags(&lockfile, || None);

        assert_eq!(skipped, [true, false]);
    }

    fn locked_package(name: &str, optional: bool) -> LockedPackage {
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: name.to_string(),
            version: "1.0.0".to_string(),
            optional,
            ..Default::default()
        }
    }

    #[test]
    fn extract_manifest_metadata_collects_legacy_license_shapes() {
        let value = serde_json::json!({
            "license": { "type": "MIT" },
            "licenses": ["Apache-2.0", { "name": "BSD-3-Clause" }],
        });

        let metadata = extract_manifest_metadata(&value);

        assert_eq!(metadata.licenses, vec!["Apache-2.0", "BSD-3-Clause", "MIT"]);
    }

    #[test]
    fn platform_skip_includes_an_optional_native_row_whose_libc_an_older_lockfile_may_have_lost() {
        let host_cpu = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "x64",
            other => other,
        };
        let mut native = locked_package("libc-flag-native", true);
        native.source = Some("registry+https://registry.npmjs.org".to_string());
        native.cpu = vec![host_cpu.to_string()];
        let mut required = native.clone();
        required.name = "libc-flag-required".to_string();
        required.optional = false;
        let flags = |lockfile_version| {
            let mut lockfile = Lockfile {
                packages: vec![native.clone(), required.clone()],
                ..Lockfile::new()
            };
            lockfile.metadata.lockfile_version = lockfile_version;
            platform_skipped_package_flags(&lockfile, || Some(serde_json::json!({})))
        };

        assert_eq!(
            flags(lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC - 1),
            [true, false],
            "an install that knew the restriction may have left the optional row out"
        );
        assert_eq!(
            flags(lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC),
            [false, false],
            "a current lockfile records the restriction"
        );
    }

    #[test]
    fn platform_skip_includes_optional_descendants_of_incompatible_package() {
        let mut platform_package = locked_package("platform-package", true);
        platform_package.cpu = vec!["wasm32".to_string()];
        platform_package.dependencies = vec!["optional-runtime@1.0.0".to_string()];
        let runtime = locked_package("optional-runtime", true);

        let skipped = platform_skipped_test_flags(vec![platform_package, runtime]);

        assert_eq!(skipped, [true, true]);
    }

    #[test]
    fn platform_skip_preserves_descendant_with_required_reachability() {
        let mut platform_package = locked_package("platform-package", true);
        platform_package.cpu = vec!["wasm32".to_string()];
        platform_package.dependencies = vec!["shared-runtime@1.0.0".to_string()];
        let runtime = locked_package("shared-runtime", false);

        let skipped = platform_skipped_test_flags(vec![platform_package, runtime]);

        assert_eq!(skipped, [true, false]);
    }

    #[test]
    fn read_parsed_manifest_entry_accepts_duplicate_keys_last_wins_and_rejects_nbsp() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        std::fs::write(
            &manifest,
            r#"{"name":"dup","version":"1.0.0","license":"MIT","license":"ISC"}"#,
        )
        .unwrap();
        let entry = read_parsed_manifest_entry(&manifest)
            .unwrap()
            .expect("manifest entry present");
        assert_eq!(entry.name.as_deref(), Some("dup"));
        assert_eq!(entry.metadata.licenses, vec!["ISC"]);

        std::fs::write(
            &manifest,
            "\u{00A0}{\"name\":\"dup\",\"version\":\"1.0.0\"}",
        )
        .unwrap();
        assert!(read_parsed_manifest_entry(&manifest).is_err());

        std::fs::write(&manifest, "[]").unwrap();
        let non_object = read_parsed_manifest_entry(&manifest)
            .unwrap()
            .expect("valid non-object JSON");
        assert!(non_object.name.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn installed_package_paths_does_not_escape_v2_store_into_host_node_modules() {
        use std::os::unix::fs::symlink;

        let fake_home = tempfile::tempdir().unwrap();
        let store_link_dir = fake_home
            .path()
            .join(".lpm/store/v2/links/parent@1.0.0+0123456789abcdef/node_modules/parent");
        std::fs::create_dir_all(&store_link_dir).unwrap();
        std::fs::write(
            store_link_dir.join("package.json"),
            r#"{"name":"parent","version":"1.0.0"}"#,
        )
        .unwrap();

        // Decoy host package outside the project and outside the V2 store link entry.
        let decoy = fake_home.path().join("node_modules/opt-host-leak");
        std::fs::create_dir_all(&decoy).unwrap();
        std::fs::write(
            decoy.join("package.json"),
            r#"{"name":"opt-host-leak","version":"1.0.0","license":"PROP-LEAK"}"#,
        )
        .unwrap();

        let project_dir = fake_home.path().join("project");
        std::fs::create_dir_all(project_dir.join("node_modules")).unwrap();
        symlink(&store_link_dir, project_dir.join("node_modules/parent")).unwrap();

        let mut parent = locked_package("parent", false);
        parent.instance_id = Some(instance(1));
        parent.dependencies = vec!["opt-host-leak@1.0.0".to_string()];
        parent.dependency_targets =
            std::collections::BTreeMap::from([("opt-host-leak".to_string(), instance(2))]);
        let mut opt_dep = locked_package("opt-host-leak", true);
        opt_dep.instance_id = Some(instance(2));

        let lockfile = Lockfile {
            packages: vec![parent, opt_dep.clone()],
            root_resolutions: std::collections::BTreeMap::from([(
                "parent".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance(1)),
                    ..Default::default()
                },
            )]),
            ..Lockfile::new()
        };
        let root_json = serde_json::json!({
            "name": "app",
            "dependencies": { "parent": "1.0.0" }
        });
        let indexes = graph::PackageIndexes::new(&lockfile.packages);
        let roots = graph::selected_roots(&root_json, &lockfile, &indexes);
        let paths = installed_package_paths_with_roots(
            &project_dir,
            &lockfile,
            &indexes,
            &roots,
            &[],
            None,
        )
        .unwrap();

        assert!(
            !paths.contains_key(&PackageInventoryKey::from_package(&opt_dep)),
            "uninstalled optional dependency must not resolve from host ~/node_modules: {paths:?}"
        );

        // Also verify custom non-standard store directory names when configured via StoreLinksRoot.
        let custom_root = fake_home.path().join("custom-vstore-dir");
        let custom_link_dir = custom_root.join("parent@1.0.0+deadbeef/node_modules/parent");
        std::fs::create_dir_all(&custom_link_dir).unwrap();
        std::fs::write(
            custom_link_dir.join("package.json"),
            r#"{"name":"parent","version":"1.0.0"}"#,
        )
        .unwrap();
        let project_custom = fake_home.path().join("project-custom");
        std::fs::create_dir_all(project_custom.join("node_modules")).unwrap();
        symlink(&custom_link_dir, project_custom.join("node_modules/parent")).unwrap();
        let store_roots = vec![StoreLinksRoot {
            raw: custom_root.clone(),
            canonical: custom_root.canonicalize().ok(),
        }];
        let custom_paths = installed_package_paths_with_roots(
            &project_custom,
            &lockfile,
            &indexes,
            &roots,
            &store_roots,
            None,
        )
        .unwrap();
        assert!(
            !custom_paths.contains_key(&PackageInventoryKey::from_package(&opt_dep)),
            "custom StoreLinksRoot boundary must block host ~/node_modules escape: {custom_paths:?}"
        );
    }

    #[test]
    fn installed_package_paths_memoizes_diamond_graph_probes_and_skips_nested_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for pkg in ["a", "b", "c", "shared"] {
            let pkg_dir = root.join("node_modules").join(pkg);
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#),
            )
            .unwrap();
        }

        let mut shared = locked_package("shared", false);
        shared.instance_id = Some(instance(10));
        let make_mid = |name: &str, id: u8| {
            let mut p = locked_package(name, false);
            p.instance_id = Some(instance(id));
            p.dependencies = vec!["shared@1.0.0".to_string()];
            p.dependency_targets =
                std::collections::BTreeMap::from([("shared".to_string(), instance(10))]);
            p
        };

        let lockfile = Lockfile {
            packages: vec![
                make_mid("a", 1),
                make_mid("b", 2),
                make_mid("c", 3),
                shared.clone(),
            ],
            root_resolutions: std::collections::BTreeMap::from([
                (
                    "a".to_string(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(instance(1)),
                        ..Default::default()
                    },
                ),
                (
                    "b".to_string(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(instance(2)),
                        ..Default::default()
                    },
                ),
                (
                    "c".to_string(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(instance(3)),
                        ..Default::default()
                    },
                ),
            ]),
            ..Lockfile::new()
        };
        let root_json = serde_json::json!({
            "name": "diamond",
            "dependencies": { "a": "1.0.0", "b": "1.0.0", "c": "1.0.0" }
        });
        let indexes = graph::PackageIndexes::new(&lockfile.packages);
        let roots = graph::selected_roots(&root_json, &lockfile, &indexes);
        let mut probes = 0usize;
        let paths = installed_package_paths_with_roots(
            root,
            &lockfile,
            &indexes,
            &roots,
            &[],
            Some(&mut probes),
        )
        .unwrap();

        assert_eq!(paths.len(), 4);
        assert!(paths.contains_key(&PackageInventoryKey::from_package(&shared)));
        // 3 root slots (a, b, c) + 2 probes for `shared` (a/node_modules/shared miss,
        // project/node_modules/shared hit); `node_modules/node_modules/shared` is skipped
        // and `b`/`c` skip `shared` completely because `shared` is already queued.
        assert_eq!(probes, 5, "unexpected slot probes on diamond graph");
    }

    #[test]
    fn read_parsed_manifest_entry_preserves_license_object_priority_and_non_string_shadowing() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        std::fs::write(
            &manifest,
            r#"{
                "name": "lic-shapes",
                "version": "1.0.0",
                "description": "typed desc",
                "homepage": "https://example.test",
                "repository": { "url": "https://example.test/repo.git" },
                "author": { "name": "Author Name" },
                "license": { "type": 123, "name": "SHOULD_NOT_WIN" },
                "licenses": [
                    { "type": "MIT", "name": "Apache-2.0" },
                    { "name": "ISC", "url": "https://isc.example" },
                    { "url": "https://custom.example/LICENSE" }
                ]
            }"#,
        )
        .unwrap();

        let entry = read_parsed_manifest_entry(&manifest)
            .unwrap()
            .expect("manifest parsed");
        assert_eq!(entry.metadata.description.as_deref(), Some("typed desc"));
        assert_eq!(
            entry.metadata.homepage.as_deref(),
            Some("https://example.test")
        );
        assert_eq!(
            entry.metadata.repository.as_deref(),
            Some("https://example.test/repo.git")
        );
        assert_eq!(entry.metadata.author.as_deref(), Some("Author Name"));
        assert_eq!(
            entry.metadata.licenses,
            vec![
                "ISC".to_string(),
                "MIT".to_string(),
                "https://custom.example/LICENSE".to_string(),
            ]
        );
    }

    #[test]
    fn installed_package_paths_resolves_intermediate_symlink_under_store_links() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let temp = tempfile::tempdir().unwrap();
            let store_links = temp.path().join("store").join("v2").join("links");
            let entry_dir = store_links.join("abc123").join("node_modules");
            std::fs::create_dir_all(&entry_dir).unwrap();

            // Real target lives outside `store/v2/links/abc123` with a sibling dependency.
            let external_root = temp.path().join("external");
            let real_pkg = external_root
                .join("node_modules")
                .join("@scope")
                .join("pkg");
            let sibling_dep = external_root.join("node_modules").join("sibling");
            std::fs::create_dir_all(&real_pkg).unwrap();
            std::fs::create_dir_all(&sibling_dep).unwrap();
            std::fs::write(
                real_pkg.join("package.json"),
                r#"{"name":"@scope/pkg","version":"1.0.0"}"#,
            )
            .unwrap();
            std::fs::write(
                sibling_dep.join("package.json"),
                r#"{"name":"sibling","version":"1.0.0"}"#,
            )
            .unwrap();

            // Intermediate `@scope` directory under the store link entry is a symlink!
            symlink(
                external_root.join("node_modules").join("@scope"),
                entry_dir.join("@scope"),
            )
            .unwrap();

            let project = temp.path().join("project");
            std::fs::create_dir_all(project.join("node_modules").join("@scope")).unwrap();
            symlink(
                entry_dir.join("@scope").join("pkg"),
                project.join("node_modules").join("@scope").join("pkg"),
            )
            .unwrap();

            let scoped = LockedPackage {
                name: "@scope/pkg".to_string(),
                version: "1.0.0".to_string(),
                instance_id: Some(instance(1)),
                dependency_targets: BTreeMap::from([("sibling".to_string(), instance(2))]),
                ..LockedPackage::default()
            };
            let sibling = LockedPackage {
                name: "sibling".to_string(),
                version: "1.0.0".to_string(),
                instance_id: Some(instance(2)),
                ..LockedPackage::default()
            };
            let lockfile = Lockfile {
                packages: vec![scoped, sibling.clone()],
                root_resolutions: BTreeMap::from([(
                    "@scope/pkg".to_string(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(instance(1)),
                        ..Default::default()
                    },
                )]),
                ..Lockfile::new()
            };
            let root_json = serde_json::json!({
                "name": "intermediate-link",
                "dependencies": { "@scope/pkg": "1.0.0" }
            });
            let indexes = graph::PackageIndexes::new(&lockfile.packages);
            let roots = graph::selected_roots(&root_json, &lockfile, &indexes);
            let store_roots = vec![StoreLinksRoot {
                canonical: store_links.canonicalize().ok(),
                raw: store_links,
            }];

            let paths = installed_package_paths_with_roots(
                &project,
                &lockfile,
                &indexes,
                &roots,
                &store_roots,
                None,
            )
            .unwrap();
            assert!(
                paths.contains_key(&PackageInventoryKey::from_package(&sibling)),
                "inventory must resolve intermediate symlinks and discover sibling dependencies"
            );
        }
    }

    #[test]
    fn read_parsed_manifest_entry_rejects_lone_surrogates_in_ignored_fields() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        std::fs::write(
            &manifest,
            r#"{"name":"bad-surrogate","version":"1.0.0","license":{"type":"MIT","comment":"\uD800"},"extra":"\uD800"}"#,
        )
        .unwrap();

        assert!(
            read_parsed_manifest_entry(&manifest).is_err(),
            "projected manifest reader must reject lone UTF-16 surrogates in ignored fields"
        );
    }
}
