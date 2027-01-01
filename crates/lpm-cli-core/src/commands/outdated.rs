mod json;

use crate::install_ui;
use crate::npm_public_source::{
    LockfileNpmMetadataDisposition, LockfileRootIndex, NpmMetadataSource, SkippedPrivatePackages,
    classify_lockfile_npm_metadata_source, read_optional_project_lockfile,
};
use futures::StreamExt;
use lpm_common::{LpmError, PackageName};
use lpm_registry::{
    MetadataFreshness, MetadataProjection, PackageMetadata, ProjectionSlot, PublicNpmAccess,
    RegistryClient, ResolutionMetadata, UpstreamRoute, VersionMetadata,
};
use lpm_resolver::specifier::Specifier;
use lpm_semver::Version;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const OUTDATED_JSON_SCHEMA_VERSION: u32 = 2;
const OUTDATED_METADATA_CONCURRENCY: usize = 64;
const OUTDATED_WARMUP_MIN_JOBS: usize = 8;
const MAX_LOOKUP_FAILURE_DETAIL_BYTES: usize = 2 * 1024;
const OFFLINE_CACHE_MAX_STALENESS: std::time::Duration =
    std::time::Duration::from_secs(365 * 24 * 60 * 60);

/// Compact stored projection containing only the fields `lpm outdated` needs
/// (`dist-tags`, version keys, `time`, and `modified`), persisted through
/// `lpm-registry`'s native format-suffixed `ProjectionSlot` so it shares exact
/// packument `content_id`, HTTP `Cache-Control`, `--prefer-offline`, and
/// `--offline` semantics without touching the resolver's `.projection` file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OutdatedProjection {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modified: Option<String>,
    #[serde(default)]
    dist_tags: HashMap<String, String>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    time: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    deprecated: HashSet<String>,
}

impl OutdatedProjection {
    fn from_metadata(metadata: &PackageMetadata) -> Self {
        Self {
            name: metadata.name.clone(),
            modified: metadata.modified.clone(),
            dist_tags: metadata.dist_tags.clone(),
            versions: metadata.versions.keys().cloned().collect(),
            time: metadata.time.clone(),
            deprecated: metadata
                .versions
                .iter()
                .filter(|(_, meta)| meta.is_deprecated())
                .map(|(version, _)| version.clone())
                .collect(),
        }
    }

    fn into_metadata(self) -> PackageMetadata {
        let deprecated = self.deprecated;
        let mut versions = HashMap::with_capacity(self.versions.len());
        for version in self.versions {
            let is_deprecated = deprecated.contains(&version);
            versions.insert(
                version.clone(),
                VersionMetadata {
                    name: self.name.clone(),
                    version,
                    deprecated: is_deprecated
                        .then(|| serde_json::Value::String("deprecated".to_string())),
                    ..Default::default()
                },
            );
        }
        PackageMetadata {
            name: self.name,
            description: None,
            license: None,
            homepage: None,
            modified: self.modified,
            dist_tags: self.dist_tags,
            versions,
            time: self.time,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        }
    }

    fn encode(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(self).ok()
    }
}

impl MetadataProjection for OutdatedProjection {
    const FORMAT: &'static str = lpm_registry::OUTDATED_VERSIONS_PROJECTION_FORMAT;
    type Query = ();

    fn decode(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

const METADATA_CACHE_MAGIC: &[u8] = b"LPM-MD-V9\n";
const METADATA_CACHE_FILE_CAP: u64 = 100 * 1024 * 1024;
const PROJECTION_MAGIC: &[u8] = b"LPM-MP-V1\n";
const PROJECTION_VERSIONS_COMPLETE: u8 = 1;
const PROJECTION_LATEST_PRESENT: u8 = 1 << 1;
const PROJECTION_COVERED_RANGES_PRESENT: u8 = 1 << 2;
const RESOLVER_MANIFEST_FORMAT: &str =
    concat!("lpm-resolver-manifest/", env!("CARGO_PKG_VERSION"), "/8");
const MP8_MAGIC: &[u8; 4] = b"MP8\0";
const MP8_SECTION_COUNT: usize = 12;
const MP8_HEADER_BYTES: usize = 4 + MP8_SECTION_COUNT * 8;
const MP8_SEC_META: usize = 0;
const MP8_SEC_VERSION_INDEX: usize = 1;
const MP8_SEC_VERSION_RECORDS: usize = 2;
const MP8_SEC_DEPENDENCIES: usize = 3;
const MP8_SEC_PEERS: usize = 4;
const MP8_SEC_CORE_STRINGS: usize = 11;
const MP8_VERSION_INDEX_STRIDE: usize = 16;
const MP8_VERSION_RECORD_STRIDE: usize = 48;
const MP8_DEPENDENCY_STRIDE: usize = 13;
const MP8_PEER_STRIDE: usize = 13;
const MP8_VFLAG_DEPRECATED: u32 = 1 << 3;
const MP8_META_VERSIONS_COMPLETE: u8 = 1 << 1;
const PUBLIC_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";

fn metadata_cache_entry_path(
    cache_dir: &Path,
    namespace: &str,
    registry_url: &str,
    name: &str,
) -> PathBuf {
    use sha2::{Digest as _, Sha256};
    let key = format!(
        "{namespace}:{}:{registry_url}:anon:{name}",
        registry_url.len()
    );
    let mut hasher = Sha256::new();
    hasher.update(METADATA_CACHE_MAGIC);
    hasher.update(key.as_bytes());
    let hash = hex::encode(hasher.finalize());
    cache_dir.join(&hash[..16])
}

fn outdated_projection_path(entry: &Path) -> PathBuf {
    use sha2::{Digest as _, Sha256};
    let format = lpm_registry::OUTDATED_VERSIONS_PROJECTION_FORMAT;
    let sanitized: String = format
        .bytes()
        .take(32)
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                char::from(byte)
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let digest = hex::encode(Sha256::digest(format.as_bytes()));
    let suffix = if trimmed.is_empty() {
        format!("{}.projection", &digest[..8])
    } else {
        format!("{trimmed}-{}.projection", &digest[..8])
    };
    entry.with_extension(suffix)
}

fn open_regular_cache_file_capped(path: &Path) -> Option<(std::fs::File, std::fs::Metadata)> {
    let (file, metadata) = lpm_registry::open_regular_cache_file(path)?;
    (metadata.len() <= METADATA_CACHE_FILE_CAP).then_some((file, metadata))
}

fn read_proj_u16_str(slice: &mut &[u8]) -> Option<String> {
    let (len_bytes, rest) = slice.split_at_checked(2)?;
    let len = usize::from(u16::from_le_bytes(len_bytes.try_into().ok()?));
    let (text_bytes, rest) = rest.split_at_checked(len)?;
    *slice = rest;
    String::from_utf8(text_bytes.to_vec()).ok()
}

struct ParsedProjectionEnvelope<'a> {
    versions_complete: bool,
    body: &'a [u8],
}

fn parse_projection_envelope<'a>(
    bytes: &'a [u8],
    expected_content_id: u128,
    expected_format: &str,
) -> Option<ParsedProjectionEnvelope<'a>> {
    let (magic, mut rest) = bytes.split_at_checked(PROJECTION_MAGIC.len())?;
    if magic != PROJECTION_MAGIC {
        return None;
    }
    let (id_bytes, next) = rest.split_at_checked(16)?;
    if u128::from_le_bytes(id_bytes.try_into().ok()?) != expected_content_id {
        return None;
    }
    let (&flags, next) = next.split_first()?;
    if flags
        & !(PROJECTION_VERSIONS_COMPLETE
            | PROJECTION_LATEST_PRESENT
            | PROJECTION_COVERED_RANGES_PRESENT)
        != 0
    {
        return None;
    }
    rest = next;
    if flags & PROJECTION_LATEST_PRESENT != 0 {
        let _latest = read_proj_u16_str(&mut rest)?;
    }
    let format = read_proj_u16_str(&mut rest)?;
    if format != expected_format {
        return None;
    }
    if flags & PROJECTION_COVERED_RANGES_PRESENT != 0 {
        let (count_bytes, next) = rest.split_at_checked(2)?;
        rest = next;
        let count = usize::from(u16::from_le_bytes(count_bytes.try_into().ok()?));
        if count > 64 {
            return None;
        }
        for _ in 0..count {
            let _ = read_proj_u16_str(&mut rest)?;
        }
    }
    Some(ParsedProjectionEnvelope {
        versions_complete: flags & PROJECTION_VERSIONS_COMPLETE != 0,
        body: rest,
    })
}

fn read_outdated_projection_from_entry(
    entry_path: &Path,
    content_id: u128,
) -> Option<OutdatedProjection> {
    use std::io::Read as _;
    let proj_path = outdated_projection_path(entry_path);
    let (file, metadata) = open_regular_cache_file_capped(&proj_path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(METADATA_CACHE_FILE_CAP)
        .read_to_end(&mut bytes)
        .ok()?;
    let env = parse_projection_envelope(
        &bytes,
        content_id,
        lpm_registry::OUTDATED_VERSIONS_PROJECTION_FORMAT,
    )?;
    OutdatedProjection::decode(env.body)
}

struct Mp8SliceReader<'a>(&'a [u8]);

impl<'a> Mp8SliceReader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&v, tail) = self.0.split_first()?;
        self.0 = tail;
        Some(v)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn skip_optional_i64(&mut self) -> Option<()> {
        match self.u8()? {
            0 => Some(()),
            1 => {
                let _ = self.u64()?;
                Some(())
            }
            _ => None,
        }
    }

    fn count(&mut self, item_bytes: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        (n.checked_mul(item_bytes)? <= self.0.len()).then_some(n)
    }

    fn str(&mut self) -> Option<&'a str> {
        let len = self.u32()? as usize;
        std::str::from_utf8(self.take(len)?).ok()
    }

    fn optional_str(&mut self) -> Option<Option<&'a str>> {
        match self.u8()? {
            0 => Some(None),
            1 => self.str().map(Some),
            _ => None,
        }
    }
}

struct Mp8Sections<'a> {
    sections: [&'a [u8]; MP8_SECTION_COUNT],
}

impl<'a> Mp8Sections<'a> {
    fn parse(body: &'a [u8]) -> Option<Self> {
        if body.len() < MP8_HEADER_BYTES || &body[0..4] != MP8_MAGIC {
            return None;
        }
        let mut sections: [&'a [u8]; MP8_SECTION_COUNT] = [&[]; MP8_SECTION_COUNT];
        let mut cursor = MP8_HEADER_BYTES;
        for (idx, slot) in sections.iter_mut().enumerate() {
            let base = 4 + idx * 8;
            let offset = u32::from_le_bytes(body[base..base + 4].try_into().ok()?) as usize;
            let len = u32::from_le_bytes(body[base + 4..base + 8].try_into().ok()?) as usize;
            if offset != cursor {
                return None;
            }
            let end = offset.checked_add(len)?;
            *slot = body.get(offset..end)?;
            cursor = end;
        }
        if cursor != body.len() {
            return None;
        }
        let v_idx = sections[MP8_SEC_VERSION_INDEX].len();
        let v_rec = sections[MP8_SEC_VERSION_RECORDS].len();
        if !v_idx.is_multiple_of(MP8_VERSION_INDEX_STRIDE)
            || !v_rec.is_multiple_of(MP8_VERSION_RECORD_STRIDE)
            || v_idx / MP8_VERSION_INDEX_STRIDE != v_rec / MP8_VERSION_RECORD_STRIDE
        {
            return None;
        }
        Some(Self { sections })
    }

    fn core_string(&self, raw_id: u32) -> Option<&'a str> {
        let zero_based = usize::try_from(raw_id).ok()?.checked_sub(1)?;
        let sec = self.sections[MP8_SEC_CORE_STRINGS];
        if sec.len() < 4 {
            return None;
        }
        let count = u32::from_le_bytes(sec[0..4].try_into().ok()?) as usize;
        if zero_based >= count {
            return None;
        }
        let spans_bytes = count.checked_mul(8)?;
        let data_offset = 4usize.checked_add(spans_bytes)?;
        if data_offset > sec.len() {
            return None;
        }
        let span_pos = 4 + zero_based * 8;
        let start = u32::from_le_bytes(sec[span_pos..span_pos + 4].try_into().ok()?) as usize;
        let len = u32::from_le_bytes(sec[span_pos + 4..span_pos + 8].try_into().ok()?) as usize;
        let abs_start = data_offset.checked_add(start)?;
        let abs_end = abs_start.checked_add(len)?;
        std::str::from_utf8(sec.get(abs_start..abs_end)?).ok()
    }
}

struct Mp8MetaSummary {
    versions_complete: bool,
    modified: Option<String>,
    dist_tags: HashMap<String, String>,
}

fn parse_mp8_meta(bytes: &[u8]) -> Option<Mp8MetaSummary> {
    let mut r = Mp8SliceReader(bytes);
    let flags = r.u8()?;
    let _version_count = r.u64()?;
    r.skip_optional_i64()?;
    r.skip_optional_i64()?;
    r.skip_optional_i64()?;
    r.skip_optional_i64()?;
    let modified = r.optional_str()?.map(str::to_owned);
    let covered_count = r.count(4)?;
    for _ in 0..covered_count {
        let _ = r.str()?;
    }
    let ws_count = r.count(4)?;
    for _ in 0..ws_count {
        let _ = r.str()?;
    }
    let _latest_version = r.optional_str()?;
    let _latest_hint = r.optional_str()?;
    let _preferred_latest = r.optional_str()?;
    let raw_tag_count = r.count(8)?;
    let mut dist_tags = HashMap::with_capacity(raw_tag_count);
    for _ in 0..raw_tag_count {
        let tag = r.str()?.to_owned();
        let val = r.str()?.to_owned();
        dist_tags.insert(tag, val);
    }
    Some(Mp8MetaSummary {
        versions_complete: flags & MP8_META_VERSIONS_COMPLETE != 0,
        modified,
        dist_tags,
    })
}

fn read_mp8_outdated_projection_from_entry(
    entry_path: &Path,
    name: &str,
    content_id: u128,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Option<OutdatedProjection> {
    use std::io::Read as _;
    let proj_path = entry_path.with_extension("projection");
    let (file, metadata) = open_regular_cache_file_capped(&proj_path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(METADATA_CACHE_FILE_CAP)
        .read_to_end(&mut bytes)
        .ok()?;
    let env = parse_projection_envelope(&bytes, content_id, RESOLVER_MANIFEST_FORMAT)?;
    // Resolver `covered_ranges` only records that some retained non-deprecated
    // version satisfied a range, not that the highest version is present, so
    // `outdated` requires both the envelope and `MP8` header to mark the
    // version table complete.
    if !env.versions_complete {
        return None;
    }
    let mp8 = Mp8Sections::parse(env.body)?;
    let meta = parse_mp8_meta(mp8.sections[MP8_SEC_META])?;
    if !meta.versions_complete {
        return None;
    }

    let canonical = lpm_resolver::CanonicalKey::from_dep_name(name);
    if release_age_policy.metadata_may_need_release_times(&canonical, meta.modified.as_deref()) {
        return None;
    }

    let v_idx = mp8.sections[MP8_SEC_VERSION_INDEX];
    let v_rec = mp8.sections[MP8_SEC_VERSION_RECORDS];
    let version_count = v_idx.len() / MP8_VERSION_INDEX_STRIDE;
    let mut versions = Vec::with_capacity(version_count);
    let mut deprecated = HashSet::new();
    for i in 0..version_count {
        let rec_off = i * MP8_VERSION_RECORD_STRIDE;
        let text_id = u32::from_le_bytes(v_rec[rec_off..rec_off + 4].try_into().ok()?);
        let text = mp8.core_string(text_id)?.to_owned();
        let idx_off = i * MP8_VERSION_INDEX_STRIDE;
        let vflags = u32::from_le_bytes(v_idx[idx_off + 12..idx_off + 16].try_into().ok()?);
        if vflags & MP8_VFLAG_DEPRECATED != 0 {
            deprecated.insert(text.clone());
        }
        versions.push(text);
    }

    Some(OutdatedProjection {
        name: name.to_owned(),
        modified: meta.modified,
        dist_tags: meta.dist_tags,
        versions,
        time: HashMap::new(),
        deprecated,
    })
}

fn try_read_local_public_npm_projection(
    cache_dir: &Path,
    npm_registry_url: &str,
    name: &str,
    max_staleness: Option<Duration>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Option<OutdatedProjection> {
    let direct_entry = metadata_cache_entry_path(cache_dir, "npm-direct", npm_registry_url, name);
    if let Some(content_id) =
        lpm_registry::valid_metadata_cache_content_id(&direct_entry, max_staleness)
    {
        if let Some(proj) = read_outdated_projection_from_entry(&direct_entry, content_id)
            && proj.name == name
        {
            return Some(proj);
        }
        if let Some(proj) = read_mp8_outdated_projection_from_entry(
            &direct_entry,
            name,
            content_id,
            release_age_policy,
        ) {
            return Some(proj);
        }
    }

    let preferred_entry =
        metadata_cache_entry_path(cache_dir, "npm-direct-preferred", npm_registry_url, name);
    if let Some(content_id) =
        lpm_registry::valid_metadata_cache_content_id(&preferred_entry, max_staleness)
        && let Some(proj) = read_mp8_outdated_projection_from_entry(
            &preferred_entry,
            name,
            content_id,
            release_age_policy,
        )
    {
        return Some(proj);
    }

    None
}

pub(crate) type Mp8ConsumerDepRanges = (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    BTreeMap<String, String>,
);

/// Extract `(dependencies, optional_dependencies, peer_dependencies)` for one
/// exact `(name, version)` from an already-cached `MP8` resolver projection on
/// disk without decoding zstd/MessagePack packuments or starting Tokio.
pub(crate) fn read_mp8_consumer_dep_ranges(
    cache_dir: &Path,
    npm_registry_url: &str,
    name: &str,
    version: &str,
    max_staleness: Option<Duration>,
) -> Option<Mp8ConsumerDepRanges> {
    use std::io::Read as _;
    for namespace in ["npm-direct-preferred", "npm-direct"] {
        let entry_path = metadata_cache_entry_path(cache_dir, namespace, npm_registry_url, name);
        let Some(content_id) =
            lpm_registry::valid_metadata_cache_content_id(&entry_path, max_staleness)
        else {
            continue;
        };
        let proj_path = entry_path.with_extension("projection");
        let Some((file, metadata)) = open_regular_cache_file_capped(&proj_path) else {
            continue;
        };
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        if file
            .take(METADATA_CACHE_FILE_CAP)
            .read_to_end(&mut bytes)
            .is_err()
        {
            continue;
        }
        let Some(env) = parse_projection_envelope(&bytes, content_id, RESOLVER_MANIFEST_FORMAT)
        else {
            continue;
        };
        let Some(mp8) = Mp8Sections::parse(env.body) else {
            continue;
        };
        let v_rec = mp8.sections[MP8_SEC_VERSION_RECORDS];
        let deps_sec = mp8.sections[MP8_SEC_DEPENDENCIES];
        let peers_sec = mp8.sections[MP8_SEC_PEERS];
        let version_count = v_rec.len() / MP8_VERSION_RECORD_STRIDE;
        let dep_count = deps_sec.len() / MP8_DEPENDENCY_STRIDE;
        let peer_count = peers_sec.len() / MP8_PEER_STRIDE;

        for i in 0..version_count {
            let off = i * MP8_VERSION_RECORD_STRIDE;
            let text_id = u32::from_le_bytes(v_rec[off..off + 4].try_into().ok()?);
            if mp8.core_string(text_id) != Some(version) {
                continue;
            }
            let dep_start = u32::from_le_bytes(v_rec[off + 4..off + 8].try_into().ok()?) as usize;
            let dep_len = u32::from_le_bytes(v_rec[off + 8..off + 12].try_into().ok()?) as usize;
            let peer_start =
                u32::from_le_bytes(v_rec[off + 12..off + 16].try_into().ok()?) as usize;
            let peer_len = u32::from_le_bytes(v_rec[off + 16..off + 20].try_into().ok()?) as usize;
            if dep_start.checked_add(dep_len)? > dep_count
                || peer_start.checked_add(peer_len)? > peer_count
            {
                return None;
            }
            let mut dependencies = BTreeMap::new();
            let mut optional_dependencies = BTreeMap::new();
            for d in dep_start..dep_start + dep_len {
                let d_off = d * MP8_DEPENDENCY_STRIDE;
                let dep_name_id = u32::from_le_bytes(deps_sec[d_off..d_off + 4].try_into().ok()?);
                let range_id = u32::from_le_bytes(deps_sec[d_off + 4..d_off + 8].try_into().ok()?);
                let alias_id = u32::from_le_bytes(deps_sec[d_off + 8..d_off + 12].try_into().ok()?);
                let flags = deps_sec[d_off + 12];
                let dep_name = mp8.core_string(dep_name_id)?.to_owned();
                let range = mp8.core_string(range_id)?;
                let spec = if alias_id != 0 {
                    let target = mp8.core_string(alias_id)?;
                    format!("npm:{target}@{range}")
                } else {
                    range.to_owned()
                };
                if flags & 1 != 0 {
                    optional_dependencies.insert(dep_name, spec);
                } else {
                    dependencies.insert(dep_name, spec);
                }
            }
            let mut peer_dependencies = BTreeMap::new();
            for p in peer_start..peer_start + peer_len {
                let p_off = p * MP8_PEER_STRIDE;
                let peer_name_id = u32::from_le_bytes(peers_sec[p_off..p_off + 4].try_into().ok()?);
                let range_id = u32::from_le_bytes(peers_sec[p_off + 4..p_off + 8].try_into().ok()?);
                let alias_id =
                    u32::from_le_bytes(peers_sec[p_off + 8..p_off + 12].try_into().ok()?);
                let peer_name = mp8.core_string(peer_name_id)?.to_owned();
                let range = mp8.core_string(range_id)?;
                let spec = if alias_id != 0 {
                    let target = mp8.core_string(alias_id)?;
                    format!("npm:{target}@{range}")
                } else {
                    range.to_owned()
                };
                peer_dependencies.insert(peer_name, spec);
            }
            return Some((dependencies, optional_dependencies, peer_dependencies));
        }
    }
    None
}

fn public_npm_auth_for_package<'a>(
    client: &RegistryClient,
    route_table: Option<&'a lpm_registry::RouteTable>,
    name: &str,
) -> Option<&'a lpm_registry::npmrc::RegistryAuth> {
    let route_table = route_table?;
    let package_url = format!("{}/{name}", client.npm_registry_url().trim_end_matches('/'));
    route_table.auth_for_url(&package_url)
}

fn upstream_route_for_metadata_route(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    route: MetadataRoute,
    name: &str,
) -> UpstreamRoute {
    match route {
        MetadataRoute::PublicNpm => {
            if let Some(auth) = public_npm_auth_for_package(client, route_table, name) {
                UpstreamRoute::Custom {
                    target: lpm_registry::npmrc::RegistryTarget {
                        base_url: Arc::from(client.npm_registry_url().trim_end_matches('/')),
                        kind: lpm_registry::npmrc::RegistryKind::NpmCompatible,
                    },
                    auth: Some(Arc::new(auth.clone())),
                }
            } else {
                UpstreamRoute::NpmDirect
            }
        }
        MetadataRoute::Lpm | MetadataRoute::ConfiguredRegistry => UpstreamRoute::LpmWorker,
    }
}

enum WarmupProbeResult {
    /// Job 0 was already decoded from local cache; reuse directly without re-decoding.
    Projected(Box<OutdatedProjection>),
    /// Local cache is warm (non-projected route); skip serialized warmup.
    Warm,
    /// Cold cache; serialize job 0 to settle connection/TLS setup.
    Cold,
}

#[cfg(test)]
async fn probe_warm_job(
    client: &RegistryClient,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    job: &MetadataJob,
) -> WarmupProbeResult {
    probe_warm_job_with_routes(client, None, release_age_policy, job).await
}

async fn probe_warm_job_with_routes(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    job: &MetadataJob,
) -> WarmupProbeResult {
    match job.route {
        MetadataRoute::PublicNpm => {
            let canonical = lpm_resolver::CanonicalKey::from_dep_name(&job.lookup_name);
            if release_age_policy.time_cutoff_applies_to_package(&canonical) {
                return WarmupProbeResult::Cold;
            }
            let npm_auth = public_npm_auth_for_package(client, route_table, &job.lookup_name);
            if npm_auth.is_none()
                && !client.force_revalidate_metadata()
                && let Some(cache_dir) = client.cache_dir()
                && let Some(proj) = try_read_local_public_npm_projection(
                    cache_dir,
                    client.npm_registry_url(),
                    &job.lookup_name,
                    client.prefer_offline_max_staleness(),
                    release_age_policy,
                )
            {
                return WarmupProbeResult::Projected(Box::new(proj));
            }
            if let Some((proj, _)) = client
                .read_direct_projected_if_fresh::<OutdatedProjection>(
                    &job.lookup_name,
                    PublicNpmAccess::from_auth(npm_auth),
                    (),
                )
                .await
            {
                return WarmupProbeResult::Projected(Box::new(proj));
            }
            WarmupProbeResult::Cold
        }
        MetadataRoute::Lpm | MetadataRoute::ConfiguredRegistry => {
            if client.is_metadata_fresh(&job.lookup_name) {
                WarmupProbeResult::Warm
            } else {
                WarmupProbeResult::Cold
            }
        }
    }
}

/// Resolve an outdated row directly from a compact `OutdatedProjection` in a
/// single O(N) pass without expanding `HashMap<String, VersionMetadata>` or
/// sorting all cached versions. Returns `None` when release-age filtering or
/// an error path needs the full `AllowedVersionLookup` fallback.
fn resolve_outdated_from_projection(
    projection: &OutdatedProjection,
    dependency: &DependencyEntry,
    roots: &LockfileRootIndex<'_>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Option<Result<OutdatedResult, LpmError>> {
    let canonical = lpm_resolver::CanonicalKey::from_dep_name(&projection.name);
    if release_age_policy.time_cutoff_applies_to_package(&canonical) {
        return None;
    }
    let installed = match roots.root_package(&dependency.name, &dependency.lookup_name) {
        Some(installed) => installed,
        None => {
            return Some(Err(LpmError::NotFound(format!(
                "no installed root resolution for '{}' targeting '{}'; run `lpm install`, then re-run `lpm outdated`",
                dependency.name, dependency.lookup_name
            ))));
        }
    };
    let current = match Version::parse(&installed.version) {
        Ok(version) => version,
        Err(error) => {
            return Some(Err(LpmError::Lockfile(format!(
                "installed root '{}' has invalid version '{}': {error}",
                dependency.name, installed.version
            ))));
        }
    };

    let latest_str = projection.dist_tags.get("latest")?;
    if !projection.versions.iter().any(|v| v == latest_str) {
        return None;
    }
    let latest_version = Version::parse(latest_str).ok()?;

    let spec = dependency.version_range.as_str();
    let wanted = if let Some(tagged) = projection.dist_tags.get(spec) {
        if !projection.versions.iter().any(|v| v == tagged) {
            return None;
        }
        tagged.clone()
    } else if projection.versions.iter().any(|v| v == spec) {
        spec.to_string()
    } else {
        let req = lpm_semver::VersionReq::parse(spec).ok()?;
        let prefer_lowest =
            release_age_policy.resolution_mode() == lpm_resolver::ResolutionMode::LowestDirect;
        let mut best_clean: Option<(Version, &str)> = None;
        let mut best_deprecated: Option<(Version, &str)> = None;
        for raw in &projection.versions {
            let Ok(parsed) = Version::parse(raw) else {
                continue;
            };
            if !req.matches(&parsed) {
                continue;
            }
            let target = if projection.deprecated.contains(raw) {
                &mut best_deprecated
            } else {
                &mut best_clean
            };
            let replace = match target {
                None => true,
                Some((existing, _)) => {
                    if prefer_lowest {
                        parsed < *existing
                    } else {
                        parsed > *existing
                    }
                }
            };
            if replace {
                *target = Some((parsed, raw.as_str()));
            }
        }
        if let Some((_, raw)) = best_clean.or(best_deprecated) {
            raw.to_string()
        } else if Version::parse(spec).is_err() && latest_version < current && req.matches(&current)
        {
            installed.version.clone()
        } else {
            return None;
        }
    };

    let wanted_version = Version::parse(&wanted).ok()?;
    let outdated = latest_version > current || wanted_version > current;
    Some(Ok(OutdatedResult {
        name: dependency.name.clone(),
        current: installed.version.clone(),
        wanted,
        wanted_range: dependency.manifest_range.clone(),
        latest: latest_str.clone(),
        section: dependency.section,
        outdated,
    }))
}

struct ManifestDependencyEntry {
    name: String,
    range: String,
    section: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MetadataRoute {
    Lpm,
    PublicNpm,
    ConfiguredRegistry,
}

struct DependencyEntry {
    name: String,
    lookup_name: String,
    version_range: String,
    manifest_range: String,
    section: &'static str,
    route: MetadataRoute,
}

struct MetadataJob {
    lookup_name: String,
    route: MetadataRoute,
    dependency_indices: Vec<usize>,
}

struct OutdatedResult {
    name: String,
    current: String,
    wanted: String,
    wanted_range: String,
    latest: String,
    section: &'static str,
    outdated: bool,
}

pub(super) struct OutdatedSourceResult {
    pub(super) name: String,
    pub(super) kind: &'static str,
    pub(super) current: String,
    pub(super) latest: String,
    pub(super) current_digest: Option<String>,
    pub(super) latest_digest: Option<String>,
    pub(super) outdated: bool,
    pub(super) transitive: bool,
}

struct LookupFailure {
    name: String,
    section: &'static str,
    reason: Arc<str>,
    error_code: &'static str,
}

type LookupOutcome = Result<OutdatedResult, LookupFailure>;

/// Check tracked source packages and shadcn items in `lpm-sources.json` for upstream updates.
pub async fn run_sources(
    client: &RegistryClient,
    project_dir: &Path,
    allow_registry_env: &[String],
    json_output: bool,
) -> Result<(), LpmError> {
    let parsed_allow_env: Vec<crate::commands::add::shadcn::AllowRegistryEnv> = allow_registry_env
        .iter()
        .map(|raw| crate::commands::add::shadcn::AllowRegistryEnv::parse(raw))
        .collect::<Result<_, _>>()?;

    let (state, _) = crate::added_sources_state::load_state_with_snapshot(project_dir)?;
    let packages = state.packages;
    if packages.is_empty() {
        if json_output {
            let stdout = std::io::stdout();
            let mut stdout = stdout.lock();
            json::write_sources(&mut stdout, &[], &[])
                .map_err(|e| crate::output::json_output_error(e, "failed to format JSON"))?;
            use std::io::Write as _;
            stdout.write_all(b"\n").map_err(LpmError::Io)?;
        } else {
            install_ui::warn("No tracked source packages in lpm-sources.json");
        }
        return Ok(());
    }

    let route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    let release_age_policy = crate::release_age_selection::resolver_policy_for_project(
        project_dir,
        None,
        false,
        json_output,
    )?;
    let (components_json, components_warnings) =
        crate::commands::add::slots::load_components_json_for_paths(project_dir);
    if !json_output && let Some(warning) = &components_warnings {
        install_ui::warn_untrusted(warning);
    }
    let has_shadcn = packages
        .values()
        .any(|r| r.source.as_ref().is_some_and(|s| s.kind == "shadcn"));
    let shadcn_http = if has_shadcn {
        Some(crate::commands::add::shadcn::fetch::ShadcnHttpClient::new()?)
    } else {
        None
    };
    let mut env_trust = if has_shadcn {
        let allowed_lpm_origins =
            crate::commands::add::shadcn::configured_lpm_origins(client.base_url());
        Some(crate::commands::add::shadcn::RegistryEnvTrust::load(
            project_dir,
            &parsed_allow_env,
            allowed_lpm_origins,
            true,
            json_output,
            false,
            true,
        )?)
    } else {
        None
    };

    enum SourceNativeRoute {
        Lpm,
        Npm(lpm_registry::UpstreamRoute),
    }

    struct NativeSourceCheck {
        name: String,
        current_ver: Option<String>,
        transitive: bool,
        route: SourceNativeRoute,
    }

    struct ShadcnSourceCheck {
        name: String,
        origin: crate::added_sources_state::AddedSourceOrigin,
        transitive: bool,
        plan: Result<crate::commands::add::shadcn::resolver::TrackedShadcnFetchPlan, LpmError>,
        secrets: Vec<String>,
    }

    let mut native_checks: Vec<NativeSourceCheck> = Vec::new();
    let mut shadcn_entries: Vec<ShadcnSourceCheck> = Vec::new();
    let mut results: Vec<OutdatedSourceResult> = Vec::new();
    let mut failures: Vec<LookupFailure> = Vec::new();
    let mut shadcn_public_directory = None;

    for (name, record) in &packages {
        // Skip partially-removed tombstone records whose version was cleared during `lpm remove`.
        if record.version.is_none() {
            continue;
        }
        if let Some(origin) = record.source.as_ref().filter(|s| s.kind == "shadcn") {
            let plan = if let (Some(http), Some(trust)) = (shadcn_http.as_ref(), env_trust.as_mut())
            {
                crate::commands::add::shadcn::resolver::plan_tracked_shadcn_fetch(
                    http,
                    &mut shadcn_public_directory,
                    name,
                    &origin.url,
                    components_json.as_ref(),
                    trust,
                )
                .await
            } else {
                Err(LpmError::Internal(
                    "shadcn env trust not initialized".to_string(),
                ))
            };
            let secrets = env_trust
                .as_ref()
                .map(|t| t.resolved_secrets_for_scrubbing())
                .unwrap_or_default();
            shadcn_entries.push(ShadcnSourceCheck {
                name: name.clone(),
                origin: origin.clone(),
                transitive: record.transitive,
                plan,
                secrets,
            });
        } else {
            if record.files.is_empty() {
                continue;
            }
            if let Err(error) = validate_registry_lookup_name(name, name) {
                failures.push(LookupFailure {
                    name: name.clone(),
                    section: "sources",
                    reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                    error_code: error.error_code(),
                });
                continue;
            }
            let route = if name.to_ascii_lowercase().starts_with("@lpm.dev/") {
                SourceNativeRoute::Lpm
            } else {
                SourceNativeRoute::Npm(route_table.route_for_package(name))
            };
            native_checks.push(NativeSourceCheck {
                name: name.clone(),
                current_ver: record.version.clone(),
                transitive: record.transitive,
                route,
            });
        }
    }

    let read_context = if native_checks.is_empty() {
        None
    } else {
        let reads = crate::commands::registry_reads::RegistryReads {
            lpm: native_checks.iter().any(|c| {
                matches!(
                    c.route,
                    SourceNativeRoute::Lpm
                        | SourceNativeRoute::Npm(lpm_registry::UpstreamRoute::LpmWorker)
                )
            }),
            npm: native_checks.iter().any(|c| {
                matches!(
                    c.route,
                    SourceNativeRoute::Npm(
                        lpm_registry::UpstreamRoute::NpmDirect
                            | lpm_registry::UpstreamRoute::Custom { .. }
                    )
                )
            }),
        };
        let context = crate::commands::registry_reads::configure_registry_read_context(
            client,
            route_table,
            reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    };
    let effective_client = read_context.as_ref().map_or(client, |c| &c.client);
    let planning_client = effective_client
        .clone_with_config()
        .without_metadata_memory_cache();

    {
        let client_ref = &planning_client;
        let policy_ref = &release_age_policy;
        let fetches = futures::stream::iter(native_checks.into_iter().map(
            |NativeSourceCheck {
                 name,
                 current_ver,
                 transitive,
                 route,
             }| async move {
                let res = async {
                    let metadata = match route {
                        SourceNativeRoute::Lpm => {
                            let mut meta =
                                fetch_metadata(client_ref, MetadataRoute::Lpm, &name).await?;
                            crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
                                client_ref,
                                &mut meta,
                                policy_ref,
                                crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly,
                                &["latest"],
                                false,
                            )
                            .await?;
                            meta
                        }
                        SourceNativeRoute::Npm(upstream_route) => {
                            let rt_src = match &upstream_route {
                                lpm_registry::UpstreamRoute::NpmDirect => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::NpmDirect
                                }
                                lpm_registry::UpstreamRoute::LpmWorker => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly
                                }
                                lpm_registry::UpstreamRoute::Custom { .. } => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::Routed(
                                        &upstream_route,
                                    )
                                }
                            };
                            let mut meta = client_ref
                                .get_npm_metadata_routed(&name, upstream_route.clone())
                                .await?;
                            crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
                                client_ref,
                                &mut meta,
                                policy_ref,
                                rt_src,
                                &["latest"],
                                false,
                            )
                            .await?;
                            meta
                        }
                    };
                    let allowed = crate::release_age_selection::AllowedVersionLookup::for_specs(
                        &metadata, policy_ref, false,
                    )?;
                    let current = current_ver.unwrap_or_else(|| "unknown".to_string());
                    let latest = allowed.latest;
                    let outdated = match (Version::parse(&current), Version::parse(&latest)) {
                        (Ok(c), Ok(l)) => c < l,
                        _ => current != latest,
                    };
                    Ok::<_, LpmError>(OutdatedSourceResult {
                        name: name.clone(),
                        kind: "package",
                        current,
                        latest,
                        current_digest: None,
                        latest_digest: None,
                        outdated,
                        transitive,
                    })
                }
                .await;
                (name, res)
            },
        ))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);
        while let Some((name, outcome)) = fetches.next().await {
            match outcome {
                Ok(row) => results.push(row),
                Err(error) => failures.push(LookupFailure {
                    name,
                    section: "sources",
                    reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                    error_code: error.error_code(),
                }),
            }
        }
    }

    if let Some(http) = shadcn_http.as_ref() {
        let fetches = futures::stream::iter(shadcn_entries.into_iter().map(
            |ShadcnSourceCheck {
                 name,
                 origin,
                 transitive,
                 plan,
                 secrets,
             }| async move {
                let res = async {
                    let plan = plan.map_err(|err| {
                        crate::commands::add::shadcn::trust::scrub_lpm_error(err, &secrets)
                    })?;
                    let (_, fetched_digest, _, _, _) =
                        crate::commands::add::shadcn::fetch::fetch_registry_item(
                            http,
                            &plan.url,
                            &plan.display_url,
                            &plan.headers,
                            plan.loopback_origin.as_ref(),
                            plan.allow_any_loopback_http,
                            &secrets,
                        )
                        .await
                        .map_err(|err| {
                            crate::commands::add::shadcn::trust::scrub_lpm_error(err, &secrets)
                        })?;
                    let outdated = fetched_digest != origin.item_digest;
                    Ok::<_, LpmError>(OutdatedSourceResult {
                        name: name.clone(),
                        kind: "shadcn",
                        current: short_digest_display(&origin.item_digest),
                        latest: short_digest_display(&fetched_digest),
                        current_digest: Some(origin.item_digest),
                        latest_digest: Some(fetched_digest),
                        outdated,
                        transitive,
                    })
                }
                .await;
                (name, secrets, res)
            },
        ))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);
        while let Some((name, secrets, outcome)) = fetches.next().await {
            match outcome {
                Ok(row) => results.push(row),
                Err(error) => {
                    let scrubbed = crate::commands::add::shadcn::trust::scrub_secrets(
                        &error.to_string(),
                        &secrets,
                    );
                    failures.push(LookupFailure {
                        name,
                        section: "sources",
                        reason: truncate_lookup_failure_detail(&scrubbed).into(),
                        error_code: error.error_code(),
                    });
                }
            }
        }
    }

    results.sort_by(|a, b| a.name.cmp(&b.name));
    failures.sort_by(|a, b| a.name.cmp(&b.name));

    if json_output {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        json::write_sources(&mut stdout, &results, &failures)
            .map_err(|e| crate::output::json_output_error(e, "failed to format JSON"))?;
        use std::io::Write as _;
        stdout.write_all(b"\n").map_err(LpmError::Io)?;
        if !failures.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
        return Ok(());
    }

    let outdated_rows: Vec<&OutdatedSourceResult> =
        results.iter().filter(|row| row.outdated).collect();
    if outdated_rows.is_empty() && failures.is_empty() {
        install_ui::done_untrusted("All tracked source packages are up to date");
        return Ok(());
    }

    if !outdated_rows.is_empty() {
        let mut table = install_ui::Table::new().indent(0);
        table.header(&["Source", "Kind", "Current", "Latest"]);
        for row in &outdated_rows {
            table.row([
                install_ui::field(&row.name),
                install_ui::dim(row.kind),
                install_ui::dim(&row.current),
                install_ui::status_ok(&row.latest),
            ]);
        }
        table.print_stdout();
        println!();
        install_ui::done_untrusted(&format!(
            "Found {} outdated {}",
            outdated_rows.len(),
            install_ui::packages_word(outdated_rows.len()),
        ));
    }

    if !failures.is_empty() {
        for failure in &failures {
            install_ui::warn_untrusted(&format!(
                "Could not check '{}': {}",
                lpm_common::sanitize_terminal_inline(&failure.name),
                lpm_common::sanitize_terminal_inline(&failure.reason)
            ));
        }
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

fn short_digest_display(digest: &str) -> String {
    let hex = digest.strip_prefix("sha256-").unwrap_or(digest);
    let prefix: String = hex.chars().take(12).collect();
    if hex.chars().count() > 12 {
        format!("sha256-{prefix}")
    } else {
        digest.to_string()
    }
}

/// Synchronous fast path for `lpm outdated --offline` / `--prefer-offline`
/// when all dependencies resolve from on-disk metadata projections without
/// initializing Tokio, `RegistryClient`, or TLS. Returns `Ok(None)` to fall
/// back to async on any cache miss, non-public route, or custom registry.
pub fn try_run_local_sync(
    project_dir: &Path,
    registry_url: Option<&str>,
    json_output: bool,
    include_npm: bool,
    prefer_offline: bool,
    no_prefer_offline: bool,
    offline: bool,
) -> Result<Option<()>, LpmError> {
    #[cfg(debug_assertions)]
    if std::env::var_os("LPM_INTERNAL_TEST_NPM_REGISTRY_URL").is_some_and(|v| !v.is_empty()) {
        return Ok(None);
    }
    if std::env::var_os("LPM_TLS_CERT").is_some()
        || std::env::var_os("LPM_FORCE_REVALIDATE").is_some()
    {
        return Ok(None);
    }

    let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
        project_dir,
        prefer_offline,
        no_prefer_offline,
        offline,
        None,
    )?;
    if !offline && !eff_prefer_offline {
        return Ok(None);
    }

    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound("no package.json found".into()));
    }
    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
    let mut dep_entries = effective_manifest_dependencies(&pkg);

    if dep_entries.is_empty() {
        if json_output {
            let json = serde_json::json!({
                "schema_version": OUTDATED_JSON_SCHEMA_VERSION,
                "success": true,
                "packages": [],
                "count": 0,
                "outdated_count": 0,
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        } else {
            install_ui::warn("No dependencies to check");
        }
        return Ok(Some(()));
    }

    let lockfile = read_optional_project_lockfile(project_dir)?;
    let roots = LockfileRootIndex::new(lockfile.as_ref());

    dep_entries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.section.cmp(right.section))
    });
    let mut resolved_ranges = resolve_catalog_ranges(project_dir, &pkg, &dep_entries)?;
    let route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        registry_url,
    )?;
    if route_table.has_any_origin_auth()
        || route_table.has_tls_overrides()
        || !route_table.npmrc_warnings().is_empty()
        || !route_table.npmrc_security_warnings().is_empty()
    {
        return Ok(None);
    }
    let Ok(lpm_root) = lpm_common::LpmRoot::from_env() else {
        return Ok(None);
    };
    let cache_dir = lpm_root.cache_metadata();
    let max_staleness = Some(if offline {
        OFFLINE_CACHE_MAX_STALENESS
    } else {
        lpm_registry::DEFAULT_PREFER_OFFLINE_MAX_STALENESS
    });

    let mut dependencies = Vec::with_capacity(dep_entries.len());
    let skipped_private = SkippedPrivatePackages::default();
    let mut skipped_non_registry: BTreeSet<String> = BTreeSet::new();
    for dependency in dep_entries {
        let resolved_range = resolved_ranges.remove(&dependency.name).ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no resolved manifest range for {}",
                dependency.name
            ))
        })?;
        if resolved_range.trim_start().starts_with("jsr:") {
            skipped_non_registry.insert(dependency.name);
            continue;
        }
        let parsed_specifier = Specifier::parse(&resolved_range).map_err(|error| {
            LpmError::PackageJson(format!(
                "dependency `{}` uses invalid package specifier `{}`: {}",
                dependency.name,
                lpm_resolver::spec_without_url_secrets(&dependency.range),
                error.reason(),
            ))
        })?;
        let (lookup_name, version_range) = match parsed_specifier {
            Specifier::SemverRange(range) => (
                dependency.name.clone(),
                if resolved_range.trim() == "latest" {
                    "latest".to_string()
                } else {
                    range
                },
            ),
            Specifier::NpmAlias { target, range } => (target, range),
            Specifier::Workspace(_)
            | Specifier::Tarball { .. }
            | Specifier::File { .. }
            | Specifier::Link { .. }
            | Specifier::Git { .. } => {
                skipped_non_registry.insert(dependency.name);
                continue;
            }
        };
        if lookup_name.starts_with("@lpm.dev/") {
            return Ok(None);
        }
        if !include_npm {
            continue;
        }
        validate_registry_lookup_name(&dependency.name, &lookup_name)?;
        let Some(locked_pkg) = roots.root_package(&dependency.name, &lookup_name) else {
            return Ok(None);
        };
        let is_public_npm = matches!(
            locked_pkg.source_kind(),
            Some(Ok(lpm_lockfile::Source::Registry { ref url }))
                if reqwest::Url::parse(url.trim()).ok().is_some_and(|parsed| {
                    parsed.scheme() == "https"
                        && parsed.port_or_known_default() == Some(443)
                        && parsed
                            .host_str()
                            .is_some_and(lpm_common::is_public_npm_host)
                })
        );
        if !is_public_npm {
            return Ok(None);
        }
        if !matches!(
            route_table.route_for_package(&lookup_name),
            UpstreamRoute::NpmDirect
        ) {
            return Ok(None);
        }
        dependencies.push(DependencyEntry {
            name: dependency.name,
            lookup_name,
            version_range,
            manifest_range: dependency.range,
            section: dependency.section,
            route: MetadataRoute::PublicNpm,
        });
    }

    // Peek release-age policy silently after route/dependency bailouts so a
    // sync fallback never records a duplicate `guarded-attempt` audit entry or
    // emits warnings before async `outdated::run` resolves the policy once.
    let Some(release_age_policy) =
        crate::release_age_selection::peek_resolver_policy_without_approval(project_dir)?
    else {
        return Ok(None);
    };

    let mut job_indices: HashMap<&str, usize> = HashMap::with_capacity(dependencies.len());
    let mut jobs: Vec<MetadataJob> = Vec::with_capacity(dependencies.len());
    for (dependency_index, dependency) in dependencies.iter().enumerate() {
        if let Some(job_index) = job_indices.get(dependency.lookup_name.as_str()).copied() {
            jobs[job_index].dependency_indices.push(dependency_index);
        } else {
            let job_index = jobs.len();
            job_indices.insert(dependency.lookup_name.as_str(), job_index);
            jobs.push(MetadataJob {
                lookup_name: dependency.lookup_name.clone(),
                route: dependency.route,
                dependency_indices: vec![dependency_index],
            });
        }
    }

    let mut outcomes: Vec<Option<LookupOutcome>> = std::iter::repeat_with(|| None)
        .take(dependencies.len())
        .collect();
    for job in &jobs {
        let Some(projection) = try_read_local_public_npm_projection(
            &cache_dir,
            PUBLIC_NPM_REGISTRY_URL,
            &job.lookup_name,
            max_staleness,
            &release_age_policy,
        ) else {
            return Ok(None);
        };
        for &dependency_index in &job.dependency_indices {
            let dependency = &dependencies[dependency_index];
            let Some(outcome) = resolve_outdated_from_projection(
                &projection,
                dependency,
                &roots,
                &release_age_policy,
            ) else {
                return Ok(None);
            };
            outcomes[dependency_index] = Some(outcome.map_err(|error| LookupFailure {
                name: dependency.name.clone(),
                section: dependency.section,
                reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                error_code: error.error_code(),
            }));
        }
    }

    let mut results = Vec::with_capacity(dependencies.len());
    let mut lookup_failures = Vec::new();
    for (dependency_index, outcome) in outcomes.into_iter().enumerate() {
        let outcome = outcome.ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no lookup outcome for {}",
                dependencies[dependency_index].name
            ))
        })?;
        match outcome {
            Ok(result) => results.push(result),
            Err(failure) => lookup_failures.push(failure),
        }
    }
    render_outdated_output(
        &results,
        &lookup_failures,
        &skipped_private,
        &skipped_non_registry,
        json_output,
        include_npm,
    )?;
    Ok(Some(()))
}

/// Check for newer versions of installed dependencies.
pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    include_npm: bool,
    offline: bool,
) -> Result<(), LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound("no package.json found".into()));
    }

    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
    let mut dep_entries = effective_manifest_dependencies(&pkg);

    if dep_entries.is_empty() {
        if json_output {
            let json = serde_json::json!({
                "schema_version": OUTDATED_JSON_SCHEMA_VERSION,
                "success": true,
                "packages": [],
                "count": 0,
                "outdated_count": 0,
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        } else {
            install_ui::warn("No dependencies to check");
        }
        return Ok(());
    }

    let lockfile = read_optional_project_lockfile(project_dir)?;
    let roots = LockfileRootIndex::new(lockfile.as_ref());
    let release_age_policy = crate::release_age_selection::resolver_policy_for_project(
        project_dir,
        None,
        false,
        json_output,
    )?;

    dep_entries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.section.cmp(right.section))
    });
    let mut resolved_ranges = resolve_catalog_ranges(project_dir, &pkg, &dep_entries)?;

    let mut dependencies = Vec::with_capacity(dep_entries.len());
    let mut skipped_private = SkippedPrivatePackages::default();
    let mut skipped_non_registry: BTreeSet<String> = BTreeSet::new();
    for dependency in dep_entries {
        let resolved_range = resolved_ranges.remove(&dependency.name).ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no resolved manifest range for {}",
                dependency.name
            ))
        })?;
        if resolved_range.trim_start().starts_with("jsr:") {
            skipped_non_registry.insert(dependency.name);
            continue;
        }
        let parsed_specifier = Specifier::parse(&resolved_range).map_err(|error| {
            LpmError::PackageJson(format!(
                "dependency `{}` uses invalid package specifier `{}`: {}",
                dependency.name,
                lpm_resolver::spec_without_url_secrets(&dependency.range),
                error.reason(),
            ))
        })?;
        let (lookup_name, version_range) = match parsed_specifier {
            Specifier::SemverRange(range) => (
                dependency.name.clone(),
                if resolved_range.trim() == "latest" {
                    "latest".to_string()
                } else {
                    range
                },
            ),
            Specifier::NpmAlias { target, range } => (target, range),
            Specifier::Workspace(_)
            | Specifier::Tarball { .. }
            | Specifier::File { .. }
            | Specifier::Link { .. }
            | Specifier::Git { .. } => {
                skipped_non_registry.insert(dependency.name);
                continue;
            }
        };
        let route = if lookup_name.starts_with("@lpm.dev/") {
            PackageName::parse(&lookup_name).map_err(|error| {
                LpmError::InvalidPackageName(format!(
                    "invalid LPM dependency name `{}` (registry name `{lookup_name}`): {error}",
                    dependency.name
                ))
            })?;
            MetadataRoute::Lpm
        } else if include_npm {
            validate_registry_lookup_name(&dependency.name, &lookup_name)?;
            match classify_lockfile_npm_metadata_source(
                &roots,
                &dependency.name,
                &lookup_name,
                client,
            ) {
                LockfileNpmMetadataDisposition::Metadata(NpmMetadataSource::PublicNpm) => {
                    MetadataRoute::PublicNpm
                }
                LockfileNpmMetadataDisposition::Metadata(NpmMetadataSource::ConfiguredRegistry) => {
                    MetadataRoute::ConfiguredRegistry
                }
                LockfileNpmMetadataDisposition::Skipped(kind) => {
                    skipped_private.record(dependency.name, kind);
                    continue;
                }
            }
        } else {
            continue;
        };
        dependencies.push(DependencyEntry {
            name: dependency.name,
            lookup_name,
            version_range,
            manifest_range: dependency.range,
            section: dependency.section,
            route,
        });
    }

    let mut job_indices: HashMap<(MetadataRoute, &str), usize> =
        HashMap::with_capacity(dependencies.len());
    let mut jobs: Vec<MetadataJob> = Vec::with_capacity(dependencies.len());
    for (dependency_index, dependency) in dependencies.iter().enumerate() {
        let key = (dependency.route, dependency.lookup_name.as_str());
        if let Some(job_index) = job_indices.get(&key).copied() {
            jobs[job_index].dependency_indices.push(dependency_index);
        } else {
            let job_index = jobs.len();
            job_indices.insert(key, job_index);
            jobs.push(MetadataJob {
                lookup_name: dependency.lookup_name.clone(),
                route: dependency.route,
                dependency_indices: vec![dependency_index],
            });
        }
    }

    let read_context = if jobs.is_empty() {
        None
    } else {
        let reads = crate::commands::registry_reads::RegistryReads {
            lpm: jobs.iter().any(|job| job.route != MetadataRoute::PublicNpm),
            npm: jobs.iter().any(|job| job.route == MetadataRoute::PublicNpm),
        };
        let context = crate::commands::registry_reads::prepare_registry_read_context(
            client,
            project_dir,
            reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    };
    let client = read_context
        .as_ref()
        .map_or(client, |context| &context.client);
    // Outdated only renders compact version rows and never installs afterward;
    // disabling the command-wide memory cache drops each packument as soon as
    // its rows are computed.
    let planning_client = if offline {
        client
            .clone_with_config()
            .without_metadata_memory_cache()
            .with_prefer_offline_max_staleness(Some(OFFLINE_CACHE_MAX_STALENESS))
    } else {
        client.clone_with_config().without_metadata_memory_cache()
    };

    let mut outcomes: Vec<Option<LookupOutcome>> = std::iter::repeat_with(|| None)
        .take(dependencies.len())
        .collect();
    {
        let planning_client_ref = &planning_client;
        let route_table_ref = read_context.as_ref().map(|ctx| &ctx.route_table);
        let release_age_policy_ref = &release_age_policy;
        let dependencies_ref = &dependencies;
        let roots_ref = &roots;

        let apply_job_result =
            |job: MetadataJob,
             metadata_result: Result<PlannedOutdatedJob, LpmError>,
             outcomes: &mut [Option<LookupOutcome>]| {
                let planned = match metadata_result {
                    Ok(result) => result,
                    Err(error) => {
                        let reason: Arc<str> =
                            truncate_lookup_failure_detail(&error.to_string()).into();
                        let error_code = error.error_code();
                        for dependency_index in job.dependency_indices {
                            let dependency = &dependencies_ref[dependency_index];
                            outcomes[dependency_index] = Some(Err(LookupFailure {
                                name: dependency.name.clone(),
                                section: dependency.section,
                                reason: Arc::clone(&reason),
                                error_code,
                            }));
                        }
                        return;
                    }
                };

                match planned {
                    PlannedOutdatedJob::Compact(projection) => {
                        let mut fallback_indices = Vec::new();
                        for &dependency_index in &job.dependency_indices {
                            let dependency = &dependencies_ref[dependency_index];
                            if let Some(result) = resolve_outdated_from_projection(
                                &projection,
                                dependency,
                                roots_ref,
                                release_age_policy_ref,
                            ) {
                                outcomes[dependency_index] = Some(result.map_err(|error| {
                                    LookupFailure {
                                        name: dependency.name.clone(),
                                        section: dependency.section,
                                        reason: truncate_lookup_failure_detail(&error.to_string())
                                            .into(),
                                        error_code: error.error_code(),
                                    }
                                }));
                            } else {
                                fallback_indices.push(dependency_index);
                            }
                        }
                        if !fallback_indices.is_empty() {
                            let metadata = projection.into_metadata();
                            let allowed =
                                crate::release_age_selection::AllowedVersionLookup::for_specs(
                                    &metadata,
                                    release_age_policy_ref,
                                    true,
                                );
                            for dependency_index in fallback_indices {
                                let dependency = &dependencies_ref[dependency_index];
                                let res = allowed
                                    .as_ref()
                                    .map_err(|e| LookupFailure {
                                        name: dependency.name.clone(),
                                        section: dependency.section,
                                        reason: truncate_lookup_failure_detail(&e.to_string())
                                            .into(),
                                        error_code: e.error_code(),
                                    })
                                    .and_then(|allowed_versions| {
                                        plan_outdated_result(
                                            dependency,
                                            &metadata,
                                            allowed_versions,
                                            roots_ref,
                                            release_age_policy_ref,
                                        )
                                        .map_err(|error| {
                                            LookupFailure {
                                                name: dependency.name.clone(),
                                                section: dependency.section,
                                                reason: truncate_lookup_failure_detail(
                                                    &error.to_string(),
                                                )
                                                .into(),
                                                error_code: error.error_code(),
                                            }
                                        })
                                    });
                                outcomes[dependency_index] = Some(res);
                            }
                        }
                    }
                    PlannedOutdatedJob::Full(metadata, allowed_versions) => {
                        for dependency_index in job.dependency_indices {
                            let dependency = &dependencies_ref[dependency_index];
                            outcomes[dependency_index] = Some(
                                plan_outdated_result(
                                    dependency,
                                    &metadata,
                                    &allowed_versions,
                                    roots_ref,
                                    release_age_policy_ref,
                                )
                                .map_err(|error| LookupFailure {
                                    name: dependency.name.clone(),
                                    section: dependency.section,
                                    reason: truncate_lookup_failure_detail(&error.to_string())
                                        .into(),
                                    error_code: error.error_code(),
                                }),
                            );
                        }
                    }
                }
            };

        // On cold online runs with many packages, send one warmup lookup first
        // so connection/TLS setup settles before opening 64 concurrent lookups.
        // When job 0 is already decoded from a local projection, apply it
        // directly so it is never decoded twice.
        let mut remaining_jobs = jobs;
        if !offline && remaining_jobs.len() >= OUTDATED_WARMUP_MIN_JOBS {
            match probe_warm_job_with_routes(
                planning_client_ref,
                route_table_ref,
                release_age_policy_ref,
                &remaining_jobs[0],
            )
            .await
            {
                WarmupProbeResult::Projected(projection) => {
                    let job = remaining_jobs.remove(0);
                    apply_job_result(
                        job,
                        Ok(PlannedOutdatedJob::Compact(*projection)),
                        &mut outcomes,
                    );
                }
                WarmupProbeResult::Warm => {}
                WarmupProbeResult::Cold => {
                    let warmup_job = remaining_jobs.remove(0);
                    let warmup_res = execute_outdated_job_with_routes(
                        planning_client_ref,
                        route_table_ref,
                        release_age_policy_ref,
                        dependencies_ref,
                        &warmup_job,
                        offline,
                    )
                    .await;
                    apply_job_result(warmup_job, warmup_res, &mut outcomes);
                }
            }
        }

        let fetches = futures::stream::iter(remaining_jobs.into_iter().map(|job| async move {
            let result = execute_outdated_job_with_routes(
                planning_client_ref,
                route_table_ref,
                release_age_policy_ref,
                dependencies_ref,
                &job,
                offline,
            )
            .await;
            (job, result)
        }))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);

        while let Some((job, metadata_result)) = fetches.next().await {
            apply_job_result(job, metadata_result, &mut outcomes);
        }
    }

    let mut results = Vec::with_capacity(dependencies.len());
    let mut lookup_failures = Vec::new();
    for (dependency_index, outcome) in outcomes.into_iter().enumerate() {
        let outcome = outcome.ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no lookup outcome for {}",
                dependencies[dependency_index].name
            ))
        })?;
        match outcome {
            Ok(result) => results.push(result),
            Err(failure) => lookup_failures.push(failure),
        }
    }
    drop(job_indices);
    drop(roots);
    drop(lockfile);
    drop(dependencies);
    drop(release_age_policy);

    render_outdated_output(
        &results,
        &lookup_failures,
        &skipped_private,
        &skipped_non_registry,
        json_output,
        include_npm,
    )
}

fn render_outdated_output(
    results: &[OutdatedResult],
    lookup_failures: &[LookupFailure],
    skipped_private: &SkippedPrivatePackages,
    skipped_non_registry: &BTreeSet<String>,
    json_output: bool,
    include_npm: bool,
) -> Result<(), LpmError> {
    if json_output {
        use std::io::Write;
        let mut writer = std::io::BufWriter::new(std::io::stdout().lock());
        let write_result = json::write(
            &mut writer,
            results,
            lookup_failures,
            skipped_private,
            skipped_non_registry,
        )
        .map_err(|error| {
            crate::output::stdout_json_error(error, "failed to serialize outdated JSON")
        })
        .and_then(|()| {
            writer
                .write_all(b"\n")
                .and_then(|()| writer.flush())
                .map_err(crate::output::stdout_io_error)
        });
        match write_result {
            Ok(()) => {}
            Err(LpmError::StdoutBrokenPipe) => {
                if !lookup_failures.is_empty() {
                    return Err(LpmError::ExitCode(1));
                }
                return Err(LpmError::StdoutBrokenPipe);
            }
            Err(error) => return Err(error),
        }
        if !lookup_failures.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
    } else {
        let outdated: Vec<_> = results.iter().filter(|result| result.outdated).collect();
        if outdated.is_empty() && lookup_failures.is_empty() {
            if let Some(message) = up_to_date_message(
                results.len(),
                skipped_private.len() + skipped_non_registry.len(),
                include_npm,
            ) {
                install_ui::done_untrusted(&message);
            }
        } else if !outdated.is_empty() {
            let mut table = install_ui::Table::new().indent(0);
            table.header(&["Section", "Package", "Current", "Wanted", "Latest"]);
            for result in &outdated {
                table.row([
                    install_ui::dim(result.section),
                    install_ui::field(&result.name),
                    install_ui::dim(&result.current),
                    install_ui::status_ok(&result.wanted),
                    style_latest_version(&result.latest, &result.wanted),
                ]);
            }
            table
                .try_print_stdout_ignoring_broken_pipe()
                .map_err(LpmError::Io)?;
            crate::output::write_stdout_ignoring_broken_pipe(&mut std::io::stdout().lock(), b"\n")
                .map_err(LpmError::Io)?;
            install_ui::done_untrusted(&format!(
                "Found {} outdated {}",
                outdated.len(),
                install_ui::packages_word(outdated.len()),
            ));
        }
        skipped_private.warn();
        if !skipped_non_registry.is_empty() {
            install_ui::warn_untrusted(&format!(
                "skipped {} local, workspace, Git, tarball, or JSR {}",
                skipped_non_registry.len(),
                install_ui::packages_word(skipped_non_registry.len()),
            ));
            install_ui::detail_names(skipped_non_registry);
        }
        if !lookup_failures.is_empty() {
            install_ui::warn_untrusted(&format!(
                "could not check {} package(s) due to registry lookup failures",
                lookup_failures.len(),
            ));
            for failure in lookup_failures {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "  {} {}: {}",
                    install_ui::dim(failure.section),
                    lpm_common::sanitize_terminal_inline(&failure.name),
                    lpm_common::sanitize_terminal_inline(&failure.reason),
                ));
            }
            return Err(LpmError::ExitCode(1));
        }
    }

    Ok(())
}

fn effective_manifest_dependencies(
    package: &lpm_workspace::PackageJson,
) -> Vec<ManifestDependencyEntry> {
    let capacity = package.dependencies.len()
        + package.dev_dependencies.len()
        + package.optional_dependencies.len();
    let mut entries = HashMap::with_capacity(capacity);
    entries.extend(package.dependencies.iter().map(|(name, range)| {
        (
            name.clone(),
            ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "dependencies",
            },
        )
    }));
    for (name, range) in &package.dev_dependencies {
        entries
            .entry(name.clone())
            .or_insert_with(|| ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "devDependencies",
            });
    }
    entries.extend(package.optional_dependencies.iter().map(|(name, range)| {
        (
            name.clone(),
            ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "optionalDependencies",
            },
        )
    }));
    entries.into_values().collect()
}

fn resolve_catalog_ranges(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    dependencies: &[ManifestDependencyEntry],
) -> Result<HashMap<String, String>, LpmError> {
    let mut ranges = dependencies
        .iter()
        .map(|dependency| (dependency.name.clone(), dependency.range.clone()))
        .collect::<HashMap<_, _>>();
    if !dependencies
        .iter()
        .any(|dependency| dependency.range.starts_with("catalog:"))
    {
        return Ok(ranges);
    }

    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(format!("failed to discover catalogs: {error}")))?;
    let catalogs = workspace.as_deref().map_or(&package.catalogs, |workspace| {
        &workspace.root_package.catalogs
    });
    lpm_workspace::resolve_catalog_protocol(&mut ranges, catalogs)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    Ok(ranges)
}

fn validate_registry_lookup_name(local_name: &str, lookup_name: &str) -> Result<(), LpmError> {
    lpm_lockfile::Lockfile::validate_package_name_and_version(lookup_name, "0.0.0").map_err(
        |error| {
            LpmError::InvalidPackageName(format!(
                "invalid npm dependency name `{lookup_name}` for `{local_name}`: {error}"
            ))
        },
    )
}

fn truncate_lookup_failure_detail(detail: &str) -> String {
    if detail.len() <= MAX_LOOKUP_FAILURE_DETAIL_BYTES {
        return detail.to_string();
    }
    let mut end = MAX_LOOKUP_FAILURE_DETAIL_BYTES;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + 32);
    truncated.push_str(&detail[..end]);
    truncated.push_str("… [remote detail truncated]");
    truncated
}

enum PlannedOutdatedJob {
    Compact(OutdatedProjection),
    Full(
        Box<PackageMetadata>,
        crate::release_age_selection::AllowedVersionLookup,
    ),
}

#[cfg(test)]
impl PlannedOutdatedJob {
    fn into_metadata_and_allowed(
        self,
        policy: &lpm_resolver::ResolverPolicy,
    ) -> (
        PackageMetadata,
        crate::release_age_selection::AllowedVersionLookup,
    ) {
        match self {
            Self::Full(metadata, allowed) => (*metadata, allowed),
            Self::Compact(projection) => {
                let metadata = projection.into_metadata();
                let allowed = crate::release_age_selection::AllowedVersionLookup::for_specs(
                    &metadata, policy, true,
                )
                .expect("compact projection should convert to AllowedVersionLookup");
                (metadata, allowed)
            }
        }
    }
}

enum FetchedOutdatedPayload {
    Projected(OutdatedProjection),
    Full(PackageMetadata),
}

struct FetchedOutdatedMetadata {
    payload: FetchedOutdatedPayload,
    from_projection: bool,
    projection_slot: Option<ProjectionSlot>,
}

#[cfg(test)]
async fn execute_outdated_job(
    client: &RegistryClient,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    dependencies: &[DependencyEntry],
    job: &MetadataJob,
    offline: bool,
) -> Result<PlannedOutdatedJob, LpmError> {
    execute_outdated_job_with_routes(client, None, release_age_policy, dependencies, job, offline)
        .await
}

async fn execute_outdated_job_with_routes(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    dependencies: &[DependencyEntry],
    job: &MetadataJob,
    offline: bool,
) -> Result<PlannedOutdatedJob, LpmError> {
    let specs: Vec<&str> = job
        .dependency_indices
        .iter()
        .map(|index| dependencies[*index].version_range.as_str())
        .collect();
    let canonical = lpm_resolver::CanonicalKey::from_dep_name(&job.lookup_name);
    let npm_auth = public_npm_auth_for_package(client, route_table, &job.lookup_name);

    if job.route == MetadataRoute::PublicNpm
        && npm_auth.is_none()
        && !client.force_revalidate_metadata()
        && let Some(cache_dir) = client.cache_dir()
        && let Some(projection) = try_read_local_public_npm_projection(
            cache_dir,
            client.npm_registry_url(),
            &job.lookup_name,
            client.prefer_offline_max_staleness(),
            release_age_policy,
        )
        && !release_age_policy.time_cutoff_applies_to_package(&canonical)
    {
        return Ok(PlannedOutdatedJob::Compact(projection));
    }

    let fetched = if offline {
        FetchedOutdatedMetadata {
            payload: FetchedOutdatedPayload::Full(
                fetch_cached_metadata_offline(
                    client,
                    route_table,
                    job.route,
                    &job.lookup_name,
                    release_age_policy,
                )
                .await?,
            ),
            from_projection: true,
            projection_slot: None,
        }
    } else {
        fetch_metadata_with_projection(client, route_table, job.route, &job.lookup_name).await?
    };

    if let FetchedOutdatedPayload::Projected(projection) = fetched.payload {
        if !release_age_policy.time_cutoff_applies_to_package(&canonical) {
            return Ok(PlannedOutdatedJob::Compact(projection));
        }
        let mut metadata = projection.into_metadata();
        return finalize_full_outdated_job(
            client,
            route_table,
            release_age_policy,
            job,
            &specs,
            offline,
            &mut metadata,
            fetched.from_projection,
            fetched.projection_slot,
        )
        .await
        .map(|allowed| PlannedOutdatedJob::Full(Box::new(metadata), allowed));
    }

    let FetchedOutdatedPayload::Full(mut metadata) = fetched.payload else {
        unreachable!();
    };
    let allowed = finalize_full_outdated_job(
        client,
        route_table,
        release_age_policy,
        job,
        &specs,
        offline,
        &mut metadata,
        fetched.from_projection,
        fetched.projection_slot,
    )
    .await?;
    Ok(PlannedOutdatedJob::Full(Box::new(metadata), allowed))
}

#[allow(clippy::too_many_arguments)]
async fn finalize_full_outdated_job(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    job: &MetadataJob,
    specs: &[&str],
    offline: bool,
    metadata: &mut PackageMetadata,
    from_projection: bool,
    projection_slot: Option<ProjectionSlot>,
) -> Result<crate::release_age_selection::AllowedVersionLookup, LpmError> {
    let need_version_list = specs.iter().any(|spec| {
        !metadata.dist_tags.contains_key(*spec) && !metadata.versions.contains_key(*spec)
    });

    if !offline {
        let time_count_before = metadata.time.len();
        let npm_auth = (job.route == MetadataRoute::PublicNpm)
            .then(|| public_npm_auth_for_package(client, route_table, &job.lookup_name))
            .flatten();
        let routed_npm = npm_auth.map(|_| {
            upstream_route_for_metadata_route(client, route_table, job.route, &job.lookup_name)
        });
        let release_time_source = match job.route {
            MetadataRoute::PublicNpm => match routed_npm.as_ref() {
                Some(route) => {
                    crate::release_age_selection::ReleaseTimeMetadataSource::Routed(route)
                }
                None => crate::release_age_selection::ReleaseTimeMetadataSource::NpmDirect,
            },
            MetadataRoute::Lpm | MetadataRoute::ConfiguredRegistry => {
                crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly
            }
        };
        crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
            client,
            metadata,
            release_age_policy,
            release_time_source,
            specs,
            need_version_list,
        )
        .await?;
        let hydrated_release_times = metadata.time.len() > time_count_before;

        // Only write the projection on a document decode or when release times
        // were newly hydrated so warm projected hits never rewrite disk.
        // Encode off the Tokio worker via `store_metadata_projection_deferred`.
        if let Some(slot) = projection_slot
            && (!from_projection || hydrated_release_times)
        {
            let projection = OutdatedProjection::from_metadata(metadata);
            client.store_metadata_projection_deferred(slot, move || projection.encode());
        }
    }

    crate::release_age_selection::AllowedVersionLookup::for_specs(
        metadata,
        release_age_policy,
        need_version_list,
    )
}

async fn fetch_cached_metadata_offline(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    route: MetadataRoute,
    name: &str,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Result<PackageMetadata, LpmError> {
    let upstream_route = upstream_route_for_metadata_route(client, route_table, route, name);
    let npm_auth = public_npm_auth_for_package(client, route_table, name);
    let (mut metadata, loaded_from_full_packument) = if route == MetadataRoute::PublicNpm
        && let Some((projected, _)) = client
            .read_direct_projected_if_fresh::<OutdatedProjection>(
                name,
                PublicNpmAccess::from_auth(npm_auth),
                (),
            )
            .await
    {
        (projected.into_metadata(), false)
    } else if let Some(cached) = client.cached_package_metadata(name, &upstream_route).await {
        (Arc::unwrap_or_clone(cached), false)
    } else if let Some(full) = client
        .cached_full_package_metadata(name, &upstream_route)
        .await
    {
        (Arc::unwrap_or_clone(full), true)
    } else {
        return Err(LpmError::Network(format!(
            "package '{name}' is not in the local metadata cache (--offline); run `lpm outdated` online first"
        )));
    };

    let canonical = lpm_resolver::CanonicalKey::from_dep_name(name);
    let missing_any_version_time = |meta: &PackageMetadata| {
        meta.versions
            .keys()
            .any(|version| !meta.time.contains_key(version))
    };
    if missing_any_version_time(&metadata)
        && release_age_policy
            .metadata_may_need_release_times(&canonical, metadata.modified.as_deref())
    {
        // Consult the lightweight release-times cache first (fast, offline-TTL
        // aware), then fall back to the full cached packument only if any
        // version still lacks a timestamp and we did not already read it.
        if let Some(release_times) = client.cached_release_times(name, &upstream_route).await {
            for (version, timestamp) in release_times.time {
                metadata.time.entry(version).or_insert(timestamp);
            }
        }
        if !loaded_from_full_packument
            && missing_any_version_time(&metadata)
            && let Some(full) = client
                .cached_full_package_metadata(name, &upstream_route)
                .await
        {
            for (version, timestamp) in &full.time {
                metadata
                    .time
                    .entry(version.clone())
                    .or_insert_with(|| timestamp.clone());
            }
        }
    }

    Ok(metadata)
}

async fn fetch_metadata(
    client: &RegistryClient,
    route: MetadataRoute,
    name: &str,
) -> Result<PackageMetadata, LpmError> {
    fetch_metadata_with_projection(client, None, route, name)
        .await
        .map(|fetched| match fetched.payload {
            FetchedOutdatedPayload::Projected(projection) => projection.into_metadata(),
            FetchedOutdatedPayload::Full(metadata) => metadata,
        })
}

async fn fetch_metadata_with_projection(
    client: &RegistryClient,
    route_table: Option<&lpm_registry::RouteTable>,
    route: MetadataRoute,
    name: &str,
) -> Result<FetchedOutdatedMetadata, LpmError> {
    match route {
        MetadataRoute::Lpm => {
            let package = PackageName::parse(name).map_err(|error| {
                LpmError::InvalidPackageName(format!(
                    "invalid LPM dependency name `{name}`: {error}"
                ))
            })?;
            let metadata = client.get_package_metadata(&package).await?;
            Ok(FetchedOutdatedMetadata {
                payload: FetchedOutdatedPayload::Full(metadata),
                from_projection: false,
                projection_slot: None,
            })
        }
        MetadataRoute::PublicNpm => {
            let npm_auth = public_npm_auth_for_package(client, route_table, name);
            let resolved = client
                .get_npm_metadata_direct_resolution_with_timings::<OutdatedProjection>(
                    name,
                    PublicNpmAccess::from_auth(npm_auth),
                    MetadataFreshness::Registry,
                )
                .await?;
            match resolved.metadata {
                ResolutionMetadata::Projected(projection) => Ok(FetchedOutdatedMetadata {
                    payload: FetchedOutdatedPayload::Projected(projection),
                    from_projection: true,
                    projection_slot: resolved.projection_slot,
                }),
                ResolutionMetadata::Document {
                    metadata,
                    projection,
                } => Ok(FetchedOutdatedMetadata {
                    payload: FetchedOutdatedPayload::Full(Arc::unwrap_or_clone(metadata)),
                    from_projection: false,
                    projection_slot: projection.or(resolved.projection_slot),
                }),
            }
        }
        MetadataRoute::ConfiguredRegistry => {
            let metadata = client.get_npm_package_metadata_proxy_only(name).await?;
            Ok(FetchedOutdatedMetadata {
                payload: FetchedOutdatedPayload::Full(metadata),
                from_projection: false,
                projection_slot: None,
            })
        }
    }
}

fn plan_outdated_result(
    dependency: &DependencyEntry,
    metadata: &PackageMetadata,
    allowed_versions: &crate::release_age_selection::AllowedVersionLookup,
    roots: &LockfileRootIndex<'_>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Result<OutdatedResult, LpmError> {
    let installed = roots
        .root_package(&dependency.name, &dependency.lookup_name)
        .ok_or_else(|| {
            LpmError::NotFound(format!(
                "no installed root resolution for '{}' targeting '{}'; run `lpm install`, then re-run `lpm outdated`",
                dependency.name, dependency.lookup_name
            ))
        })?;
    let current = Version::parse(&installed.version).map_err(|error| {
        LpmError::Lockfile(format!(
            "installed root '{}' has invalid version '{}': {error}",
            dependency.name, installed.version
        ))
    })?;
    let latest = allowed_versions.latest.clone();
    let latest_version = Version::parse(&latest).map_err(|error| {
        LpmError::Registry(format!(
            "registry selected invalid latest version '{}@{latest}': {error}",
            metadata.name
        ))
    })?;
    let wanted = match allowed_versions.resolve_spec(
        metadata,
        &dependency.version_range,
        release_age_policy,
    ) {
        Ok(wanted) => wanted,
        Err(_)
            if Version::parse(&dependency.version_range).is_err()
                && latest_version < current
                && lpm_semver::VersionReq::parse(&dependency.version_range)
                    .is_ok_and(|requirement| requirement.matches(&current)) =>
        {
            installed.version.clone()
        }
        Err(error) => return Err(error),
    };
    let wanted_version = Version::parse(&wanted).map_err(|error| {
        LpmError::Registry(format!(
            "registry selected invalid wanted version '{}@{wanted}': {error}",
            metadata.name
        ))
    })?;
    let outdated = latest_version > current || wanted_version > current;

    Ok(OutdatedResult {
        name: dependency.name.clone(),
        current: installed.version.clone(),
        wanted,
        wanted_range: dependency.manifest_range.clone(),
        latest,
        section: dependency.section,
        outdated,
    })
}

/// The success line when nothing checked is outdated. It counts the entries
/// checked, and says nothing when every entry was skipped, so a run that
/// checked nothing never reads as all clear.
fn up_to_date_message(checked: usize, skipped: usize, include_npm: bool) -> Option<String> {
    let kind = if include_npm { "package.json" } else { "LPM" };
    match checked {
        0 if skipped > 0 => None,
        0 => Some(format!("No {kind} dependency entries to check")),
        1 => Some(format!(
            "The 1 checked {kind} dependency entry is up to date"
        )),
        checked => Some(format!(
            "All {checked} checked {kind} dependency entries are up to date"
        )),
    }
}

fn style_latest_version(latest: &str, wanted: &str) -> install_ui::TerminalFragment {
    let latest_major = lpm_semver::Version::parse(latest).ok().map(|v| v.major());
    let wanted_major = lpm_semver::Version::parse(wanted).ok().map(|v| v.major());
    if matches!((wanted_major, latest_major), (Some(wanted), Some(latest)) if latest > wanted) {
        install_ui::red(latest)
    } else {
        install_ui::yellow(latest)
    }
}

#[cfg(test)]
mod tests {
    use super::{LookupFailure, json, up_to_date_message};
    use std::collections::BTreeSet;

    fn failure(name: &str, error_code: &'static str) -> LookupFailure {
        LookupFailure {
            name: name.to_string(),
            section: "dependencies",
            reason: format!("{name} failed").into(),
            error_code,
        }
    }

    fn json_with(failures: &[LookupFailure]) -> serde_json::Value {
        let mut bytes = Vec::new();
        json::write(
            &mut bytes,
            &[],
            failures,
            &super::SkippedPrivatePackages::default(),
            &BTreeSet::new(),
        )
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn json_failures_report_the_code_they_share_instead_of_registry() {
        let json = json_with(&[failure("a", "not_found"), failure("b", "not_found")]);

        assert_eq!(json["error_code"], "not_found");
        assert_eq!(json["unresolved"][0]["error_code"], "not_found");
        assert_eq!(json["unresolved"][1]["error_code"], "not_found");
    }

    #[test]
    fn json_failures_of_different_kinds_report_registry_and_each_their_own_code() {
        let json = json_with(&[failure("a", "network"), failure("b", "resolution_failed")]);

        assert_eq!(json["error_code"], "registry");
        assert_eq!(json["unresolved"][0]["error_code"], "network");
        assert_eq!(json["unresolved"][1]["error_code"], "resolution_failed");
    }

    #[test]
    fn the_up_to_date_message_counts_the_entries_checked() {
        assert_eq!(
            up_to_date_message(2, 96, true).as_deref(),
            Some("All 2 checked package.json dependency entries are up to date")
        );
        assert_eq!(
            up_to_date_message(1, 0, false).as_deref(),
            Some("The 1 checked LPM dependency entry is up to date")
        );
    }

    #[test]
    fn a_run_that_skipped_every_entry_claims_nothing_is_up_to_date() {
        assert_eq!(up_to_date_message(0, 40, true), None);
    }

    #[test]
    fn a_project_without_dependencies_says_there_was_nothing_to_check() {
        assert_eq!(
            up_to_date_message(0, 0, true).as_deref(),
            Some("No package.json dependency entries to check")
        );
    }

    #[test]
    fn outdated_projection_roundtrips_dist_tags_versions_and_time() {
        use super::{
            MetadataProjection as _, OutdatedProjection, PackageMetadata, VersionMetadata,
        };
        use std::collections::HashMap;

        let mut dist_tags = HashMap::new();
        dist_tags.insert("latest".to_string(), "2.0.0".to_string());
        let mut versions = HashMap::new();
        versions.insert(
            "1.0.0".to_string(),
            VersionMetadata {
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                ..Default::default()
            },
        );
        versions.insert(
            "2.0.0".to_string(),
            VersionMetadata {
                name: "demo".to_string(),
                version: "2.0.0".to_string(),
                ..Default::default()
            },
        );
        let mut time = HashMap::new();
        time.insert("1.0.0".to_string(), "2024-01-01T00:00:00.000Z".to_string());
        time.insert("2.0.0".to_string(), "2025-01-01T00:00:00.000Z".to_string());
        let metadata = PackageMetadata {
            name: "demo".to_string(),
            description: None,
            license: None,
            homepage: None,
            modified: Some("2025-01-01T00:00:00.000Z".to_string()),
            dist_tags,
            versions,
            time,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        };

        let encoded = OutdatedProjection::from_metadata(&metadata)
            .encode()
            .expect("encode projection");
        let decoded = OutdatedProjection::decode(&encoded).expect("decode projection");
        let reconstructed = decoded.into_metadata();
        assert_eq!(reconstructed.name, "demo");
        assert_eq!(
            reconstructed.dist_tags.get("latest").map(String::as_str),
            Some("2.0.0")
        );
        assert!(reconstructed.versions.contains_key("1.0.0"));
        assert!(reconstructed.versions.contains_key("2.0.0"));
        assert_eq!(
            reconstructed.time.get("2.0.0").map(String::as_str),
            Some("2025-01-01T00:00:00.000Z")
        );
        assert_eq!(
            reconstructed.modified.as_deref(),
            Some("2025-01-01T00:00:00.000Z")
        );
    }

    #[tokio::test]
    async fn outdated_projection_coexists_with_resolver_projection_and_is_not_rewritten_on_warm_hit()
     {
        use super::{DependencyEntry, MetadataJob, MetadataRoute, execute_outdated_job};
        use axum::{Router, http::HeaderMap, http::header::CACHE_CONTROL, routing::get};
        use lpm_registry::{
            MetadataFreshness, MetadataProjection, PublicNpmAccess, RegistryClient,
            ResolutionMetadata,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug, PartialEq, Eq)]
        struct FakeResolverProjection(Vec<u8>);
        impl MetadataProjection for FakeResolverProjection {
            const FORMAT: &'static str = "lpm-resolver-manifest/test/8";
            type Query = ();
            fn decode(bytes: &[u8]) -> Option<Self> {
                Some(Self(bytes.to_vec()))
            }
        }

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/coexist-proj-pkg",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut headers = HeaderMap::new();
                    headers.insert(CACHE_CONTROL, "public, max-age=300".parse().unwrap());
                    (
                        headers,
                        axum::Json(serde_json::json!({
                            "name": "coexist-proj-pkg",
                            "dist-tags": { "latest": "2.0.0" },
                            "versions": {
                                "1.0.0": { "name": "coexist-proj-pkg", "version": "1.0.0" },
                                "2.0.0": { "name": "coexist-proj-pkg", "version": "2.0.0" }
                            }
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .without_metadata_memory_cache();
        let policy = lpm_resolver::ResolverPolicy::default();
        let deps = vec![DependencyEntry {
            name: "coexist-proj-pkg".into(),
            lookup_name: "coexist-proj-pkg".into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::PublicNpm,
        }];
        let job = MetadataJob {
            lookup_name: "coexist-proj-pkg".into(),
            route: MetadataRoute::PublicNpm,
            dependency_indices: vec![0],
        };

        // 1. Seed the resolver projection first via `lpm-registry`.
        let resolver_res = client
            .get_npm_metadata_direct_resolution_with_timings::<FakeResolverProjection>(
                "coexist-proj-pkg",
                PublicNpmAccess::ANONYMOUS,
                MetadataFreshness::Registry,
            )
            .await
            .expect("resolver fetch");
        let resolver_slot = match resolver_res.metadata {
            ResolutionMetadata::Document { projection, .. } => {
                projection.or(resolver_res.projection_slot).unwrap()
            }
            ResolutionMetadata::Projected(_) => panic!("expected cold document"),
        };
        client.store_metadata_projection(resolver_slot, b"resolver-manifest-bytes".to_vec());
        client.flush_pending_cache_writes().await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 2. Run `lpm outdated` — reuses cached packument (0 HTTP) and stores
        //    its own format-suffixed `.outdated-versions-2-*.projection` without
        //    clobbering the resolver's `.projection`.
        let _ = execute_outdated_job(&client, &policy, &deps, &job, false)
            .await
            .expect("first outdated job");
        client.flush_pending_cache_writes().await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let mut projection_files: Vec<std::path::PathBuf> = std::fs::read_dir(cache_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".projection"))
            })
            .collect();
        projection_files.sort();
        assert_eq!(
            projection_files.len(),
            2,
            "resolver and outdated projections must coexist as separate files: {projection_files:?}"
        );

        let outdated_proj_path = projection_files
            .iter()
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains("outdated-versions-2"))
            })
            .expect("outdated-versions-2 projection file")
            .clone();

        // 3. Resolver projection must still read back intact!
        let resolver_warm = client
            .read_direct_projected_if_fresh::<FakeResolverProjection>(
                "coexist-proj-pkg",
                PublicNpmAccess::ANONYMOUS,
                (),
            )
            .await
            .expect("resolver projection must remain readable");
        assert_eq!(
            resolver_warm.0,
            FakeResolverProjection(b"resolver-manifest-bytes".to_vec())
        );

        // 4. Backdate outdated projection mtime; warm `lpm outdated` hit must
        //    NOT rewrite the projection file on disk.
        let past =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&outdated_proj_path)
            .unwrap();
        file.set_modified(past).unwrap();
        drop(file);

        let _ = execute_outdated_job(&client, &policy, &deps, &job, false)
            .await
            .expect("warm outdated job");
        client.flush_pending_cache_writes().await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let mtime_after = std::fs::metadata(&outdated_proj_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_after, past,
            "warm projected hit must not rewrite its projection file on disk"
        );

        server.abort();
    }

    #[tokio::test]
    async fn outdated_honors_short_max_age_and_revalidates_expired_cache_without_prefer_offline() {
        use super::{DependencyEntry, MetadataJob, MetadataRoute, execute_outdated_job};
        use axum::{Router, http::HeaderMap, http::header::CACHE_CONTROL, routing::get};
        use lpm_registry::RegistryClient;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, SystemTime};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/short-ttl-pkg",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    let latest = if n == 1 { "1.1.0" } else { "1.2.0" };
                    let mut headers = HeaderMap::new();
                    headers.insert(CACHE_CONTROL, "public, max-age=60".parse().unwrap());
                    (
                        headers,
                        axum::Json(serde_json::json!({
                            "name": "short-ttl-pkg",
                            "dist-tags": { "latest": latest },
                            "versions": {
                                "1.0.0": { "name": "short-ttl-pkg", "version": "1.0.0" },
                                "1.1.0": { "name": "short-ttl-pkg", "version": "1.1.0" },
                                "1.2.0": { "name": "short-ttl-pkg", "version": "1.2.0" }
                            }
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let online_client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .without_metadata_memory_cache();
        let prefer_offline_client = online_client
            .clone_with_config()
            .with_prefer_offline_max_staleness(Some(Duration::from_secs(24 * 60 * 60)));

        let policy = lpm_resolver::ResolverPolicy::default();
        let deps = vec![DependencyEntry {
            name: "short-ttl-pkg".into(),
            lookup_name: "short-ttl-pkg".into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::PublicNpm,
        }];
        let job = MetadataJob {
            lookup_name: "short-ttl-pkg".into(),
            route: MetadataRoute::PublicNpm,
            dependency_indices: vec![0],
        };

        // 1. Initial online fetch caches with `max-age=60`.
        let (meta1, _) = execute_outdated_job(&online_client, &policy, &deps, &job, false)
            .await
            .unwrap()
            .into_metadata_and_allowed(&policy);
        online_client.flush_pending_cache_writes().await;
        assert_eq!(
            meta1.dist_tags.get("latest").map(String::as_str),
            Some("1.1.0")
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 2. Immediate warm check reuses cached projection while fresh.
        let (meta2, _) = execute_outdated_job(&online_client, &policy, &deps, &job, false)
            .await
            .unwrap()
            .into_metadata_and_allowed(&policy);
        assert_eq!(
            meta2.dist_tags.get("latest").map(String::as_str),
            Some("1.1.0")
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 3. Deterministically age the cache entry by 120s (past `max-age=60`,
        //    yet well below the 300s default TTL) without real wall-clock sleeps.
        lpm_registry::set_metadata_cache_validation_time(
            cache_dir.path(),
            SystemTime::now() - Duration::from_secs(120),
        );

        // 4. `--prefer-offline` still reuses the stale cached projection without
        //    refreshing it for plain online callers.
        let (meta_po, _) =
            execute_outdated_job(&prefer_offline_client, &policy, &deps, &job, false)
                .await
                .unwrap()
                .into_metadata_and_allowed(&policy);
        assert_eq!(
            meta_po.dist_tags.get("latest").map(String::as_str),
            Some("1.1.0")
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 5. Plain online `lpm outdated` MUST revalidate over the network (not
        //    trust the expired entry or stretch `max-age=60` to 300s).
        let (meta3, _) = execute_outdated_job(&online_client, &policy, &deps, &job, false)
            .await
            .unwrap()
            .into_metadata_and_allowed(&policy);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            meta3.dist_tags.get("latest").map(String::as_str),
            Some("1.2.0")
        );

        server.abort();
    }

    #[tokio::test]
    async fn offline_stale_release_times_entry_does_not_mask_newer_full_packument_versions() {
        use super::{
            DependencyEntry, MetadataJob, MetadataRoute, OFFLINE_CACHE_MAX_STALENESS,
            execute_outdated_job,
        };
        use axum::{
            Router, extract::Query, http::HeaderMap, http::header::CACHE_CONTROL, routing::get,
        };
        use lpm_registry::{RegistryClient, UpstreamRoute};
        use std::collections::HashMap;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mature_ts = "2024-01-01T00:00:00.000Z";
        let hydrated_1_1_ts = "2024-06-15T00:00:00.000Z";
        let recent_modified = jiff::Timestamp::now().to_string();
        let serve_newer_packument = Arc::new(AtomicBool::new(false));
        let newer_flag = Arc::clone(&serve_newer_packument);
        let recent_for_route = recent_modified.clone();

        let app = Router::new().route(
            "/api/registry/@lpm.dev/owner.merge-times",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let newer_flag = Arc::clone(&newer_flag);
                let recent_modified = recent_for_route.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(CACHE_CONTROL, "public, max-age=300".parse().unwrap());
                    if params.get("release_times").map(String::as_str) == Some("1") {
                        // Hydrated release-times cache covers 1.0.0 & 1.1.0 (with
                        // a distinct timestamp for 1.1.0) but is missing 1.2.0.
                        return (
                            headers,
                            axum::Json(serde_json::json!({
                                "name": "@lpm.dev/owner.merge-times",
                                "time": {
                                    "1.0.0": mature_ts,
                                    "1.1.0": hydrated_1_1_ts
                                }
                            })),
                        );
                    }
                    if newer_flag.load(Ordering::SeqCst) {
                        // Fresher full packument includes 1.2.0 with its mature timestamp.
                        return (
                            headers,
                            axum::Json(serde_json::json!({
                                "name": "@lpm.dev/owner.merge-times",
                                "modified": recent_modified,
                                "dist-tags": { "latest": "1.2.0" },
                                "versions": {
                                    "1.0.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.0.0" },
                                    "1.1.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.1.0" },
                                    "1.2.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.2.0" }
                                },
                                "time": {
                                    "1.0.0": mature_ts,
                                    "1.1.0": mature_ts,
                                    "1.2.0": mature_ts
                                }
                            })),
                        );
                    }
                    // Abbreviated packument lists 1.2.0 without inline `time`.
                    (
                        headers,
                        axum::Json(serde_json::json!({
                            "name": "@lpm.dev/owner.merge-times",
                            "modified": recent_modified,
                            "dist-tags": { "latest": "1.2.0" },
                            "versions": {
                                "1.0.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.0.0" },
                                "1.1.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.1.0" },
                                "1.2.0": { "name": "@lpm.dev/owner.merge-times", "version": "1.2.0" }
                            }
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_base_url(format!("http://{addr}"))
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .without_metadata_memory_cache();

        let pkg_name = "@lpm.dev/owner.merge-times";
        // 1. Populate the older `npm-worker-release-times` cache (missing 1.2.0)
        //    and the abbreviated packument (listing 1.2.0 without `time`).
        let _ = client
            .get_npm_release_times_routed_full(pkg_name, UpstreamRoute::LpmWorker)
            .await
            .unwrap();
        let parsed = lpm_common::PackageName::parse(pkg_name).unwrap();
        let _ = client.get_package_metadata(&parsed).await.unwrap();

        // 2. Populate a fresher full cached packument containing 1.2.0's timestamp.
        serve_newer_packument.store(true, Ordering::SeqCst);
        let _ = client
            .get_npm_package_metadata_full(pkg_name)
            .await
            .unwrap();
        client.flush_pending_cache_writes().await;

        // Shut down the server so the offline run cannot touch the network.
        server.abort();

        let offline_client = client
            .clone_with_config()
            .with_prefer_offline_max_staleness(Some(OFFLINE_CACHE_MAX_STALENESS));
        let policy = lpm_resolver::ResolverPolicy::new(86_400, lpm_resolver::TrustPolicyMode::Off);
        let deps = vec![DependencyEntry {
            name: pkg_name.into(),
            lookup_name: pkg_name.into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::Lpm,
        }];
        let job = MetadataJob {
            lookup_name: pkg_name.into(),
            route: MetadataRoute::Lpm,
            dependency_indices: vec![0],
        };

        let (metadata, allowed) = execute_outdated_job(&offline_client, &policy, &deps, &job, true)
            .await
            .expect("offline outdated job should succeed using full packument + release times")
            .into_metadata_and_allowed(&policy);
        assert_eq!(
            metadata.time.get("1.1.0").map(String::as_str),
            Some(hydrated_1_1_ts),
            "hydrated release-times timestamps should take precedence over full packument timestamps"
        );
        assert_eq!(
            metadata.time.get("1.2.0").map(String::as_str),
            Some(mature_ts),
            "older release-times cache missing 1.2.0 must not mask 1.2.0 from the full cached packument"
        );
        assert_eq!(allowed.latest, "1.2.0");
    }

    #[test]
    fn compact_outdated_projection_resolves_ranges_and_prefers_non_deprecated_without_metadata_expansion()
     {
        use super::{
            DependencyEntry, LockfileRootIndex, MetadataRoute, OutdatedProjection,
            resolve_outdated_from_projection,
        };
        use std::collections::{HashMap, HashSet};

        let mut lockfile = lpm_lockfile::Lockfile::default();
        let pkg_id = lpm_common::PackageInstanceId::derive(
            "demo",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "demo",
        );
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "demo".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(pkg_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "demo".into(),
            lpm_lockfile::LockedRootResolution {
                package: "demo".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                instance_id: Some(pkg_id),
            },
        );
        let roots = LockfileRootIndex::new(Some(&lockfile));
        let policy = lpm_resolver::ResolverPolicy::default();

        let projection = OutdatedProjection {
            name: "demo".into(),
            modified: None,
            dist_tags: HashMap::from([("latest".into(), "2.0.0".into())]),
            versions: vec![
                "1.0.0".into(),
                "1.2.0".into(),
                "1.3.0".into(),
                "2.0.0".into(),
            ],
            time: HashMap::new(),
            deprecated: HashSet::from(["1.3.0".into()]),
        };
        let dep = DependencyEntry {
            name: "demo".into(),
            lookup_name: "demo".into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::PublicNpm,
        };

        let res = resolve_outdated_from_projection(&projection, &dep, &roots, &policy)
            .expect("compact path should handle non-release-age projection")
            .expect("resolution should succeed");
        assert_eq!(res.current, "1.0.0");
        assert_eq!(res.wanted, "1.2.0");
        assert_eq!(res.latest, "2.0.0");
        assert!(res.outdated);
    }

    #[test]
    fn outdated_projection_round_trip_preserves_deprecated_versions() {
        use super::{MetadataProjection as _, OutdatedProjection};
        use lpm_registry::{PackageMetadata, VersionMetadata};
        use std::collections::HashMap;

        let metadata = PackageMetadata {
            name: "dep-pkg".into(),
            description: None,
            license: None,
            homepage: None,
            modified: None,
            dist_tags: HashMap::from([("latest".into(), "2.0.0".into())]),
            versions: HashMap::from([
                (
                    "1.0.0".into(),
                    VersionMetadata {
                        name: "dep-pkg".into(),
                        version: "1.0.0".into(),
                        ..Default::default()
                    },
                ),
                (
                    "1.2.0".into(),
                    VersionMetadata {
                        name: "dep-pkg".into(),
                        version: "1.2.0".into(),
                        deprecated: Some(serde_json::Value::String("use 2.0.0".into())),
                        ..Default::default()
                    },
                ),
                (
                    "2.0.0".into(),
                    VersionMetadata {
                        name: "dep-pkg".into(),
                        version: "2.0.0".into(),
                        ..Default::default()
                    },
                ),
            ]),
            time: HashMap::new(),
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        };

        let encoded = OutdatedProjection::from_metadata(&metadata)
            .encode()
            .expect("projection must encode");
        let decoded = OutdatedProjection::decode(&encoded).expect("projection must decode");
        assert!(decoded.deprecated.contains("1.2.0"));
        assert!(!decoded.deprecated.contains("1.0.0"));

        let expanded = decoded.into_metadata();
        assert!(expanded.versions["1.2.0"].is_deprecated());
        assert!(!expanded.versions["1.0.0"].is_deprecated());
    }

    fn build_mp8_projection_bytes(
        content_id: u128,
        versions_complete: bool,
        covered_ranges: &[&str],
        versions: &[&str],
        dist_tags: &[(&str, &str)],
    ) -> Vec<u8> {
        use super::{
            MP8_MAGIC, MP8_META_VERSIONS_COMPLETE, MP8_SECTION_COUNT, PROJECTION_MAGIC,
            PROJECTION_VERSIONS_COMPLETE, RESOLVER_MANIFEST_FORMAT,
        };

        fn write_u16_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }

        fn write_u32_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }

        let mut core_strings = Vec::new();
        core_strings.extend_from_slice(&(versions.len() as u32).to_le_bytes());
        let mut cursor = 0u32;
        for version in versions {
            core_strings.extend_from_slice(&cursor.to_le_bytes());
            core_strings.extend_from_slice(&(version.len() as u32).to_le_bytes());
            cursor += version.len() as u32;
        }
        for version in versions {
            core_strings.extend_from_slice(version.as_bytes());
        }

        let mut meta = Vec::new();
        meta.push(if versions_complete {
            MP8_META_VERSIONS_COMPLETE
        } else {
            0u8
        });
        meta.extend_from_slice(&(versions.len() as u64).to_le_bytes());
        meta.extend_from_slice(&[0u8; 4]);
        meta.push(0u8);
        meta.extend_from_slice(&(covered_ranges.len() as u32).to_le_bytes());
        for range in covered_ranges {
            write_u32_str(&mut meta, range);
        }
        meta.extend_from_slice(&0u32.to_le_bytes());
        meta.extend_from_slice(&[0u8; 3]);
        meta.extend_from_slice(&(dist_tags.len() as u32).to_le_bytes());
        for (tag, val) in dist_tags {
            write_u32_str(&mut meta, tag);
            write_u32_str(&mut meta, val);
        }

        let v_idx = vec![0u8; versions.len() * 16];
        let mut v_rec = vec![0u8; versions.len() * 48];
        for i in 0..versions.len() {
            let off = i * 48;
            v_rec[off..off + 4].copy_from_slice(&((i + 1) as u32).to_le_bytes());
        }

        let mut sections: Vec<Vec<u8>> = vec![Vec::new(); MP8_SECTION_COUNT];
        sections[0] = meta;
        sections[1] = v_idx;
        sections[2] = v_rec;
        sections[11] = core_strings;

        let mut mp8_body = Vec::new();
        mp8_body.extend_from_slice(MP8_MAGIC);
        let mut offset = 4 + MP8_SECTION_COUNT * 8;
        for sec in &sections {
            mp8_body.extend_from_slice(&(offset as u32).to_le_bytes());
            mp8_body.extend_from_slice(&(sec.len() as u32).to_le_bytes());
            offset += sec.len();
        }
        for sec in &sections {
            mp8_body.extend_from_slice(sec);
        }

        let mut envelope = Vec::new();
        envelope.extend_from_slice(PROJECTION_MAGIC);
        envelope.extend_from_slice(&content_id.to_le_bytes());
        envelope.push(if versions_complete {
            PROJECTION_VERSIONS_COMPLETE
        } else {
            0u8
        });
        write_u16_str(&mut envelope, RESOLVER_MANIFEST_FORMAT);
        envelope.extend_from_slice(&mp8_body);
        envelope
    }

    #[test]
    fn mp8_outdated_projection_rejects_incomplete_even_when_range_is_covered() {
        use super::read_mp8_outdated_projection_from_entry;

        let dir = tempfile::tempdir().unwrap();
        let entry_path = dir.path().join("entry");
        let proj_path = entry_path.with_extension("projection");
        let content_id = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128;

        let incomplete = build_mp8_projection_bytes(
            content_id,
            false,
            &["^1.0.0"],
            &["1.0.0"],
            &[("latest", "1.0.0")],
        );
        std::fs::write(&proj_path, &incomplete).unwrap();

        let highest_policy = lpm_resolver::ResolverPolicy::default();
        assert!(
            read_mp8_outdated_projection_from_entry(
                &entry_path,
                "demo",
                content_id,
                &highest_policy,
            )
            .is_none(),
            "incomplete MP8 projection must be rejected even when covered_ranges lists ^1.0.0"
        );

        let lowest_policy = lpm_resolver::ResolverPolicy::default()
            .with_resolution_mode(lpm_resolver::ResolutionMode::LowestDirect);
        assert!(
            read_mp8_outdated_projection_from_entry(
                &entry_path,
                "demo",
                content_id,
                &lowest_policy,
            )
            .is_none(),
            "LowestDirect must also reject incomplete MP8 projections"
        );

        let complete = build_mp8_projection_bytes(
            content_id,
            true,
            &["^1.0.0"],
            &["1.0.0", "1.5.0"],
            &[("latest", "1.5.0")],
        );
        // Contradictory completeness flags (only envelope or only MP8 meta set)
        // must fail closed.
        let mut env_only_complete = incomplete;
        env_only_complete[4 + 16] = super::PROJECTION_VERSIONS_COMPLETE;
        std::fs::write(&proj_path, &env_only_complete).unwrap();
        assert!(
            read_mp8_outdated_projection_from_entry(
                &entry_path,
                "demo",
                content_id,
                &highest_policy,
            )
            .is_none(),
            "envelope-only completeness flag must be rejected when MP8 meta is incomplete"
        );

        let mut meta_only_complete = complete.clone();
        meta_only_complete[4 + 16] = 0;
        std::fs::write(&proj_path, &meta_only_complete).unwrap();
        assert!(
            read_mp8_outdated_projection_from_entry(
                &entry_path,
                "demo",
                content_id,
                &highest_policy,
            )
            .is_none(),
            "MP8-only completeness flag must be rejected when envelope is incomplete"
        );

        std::fs::write(&proj_path, &complete).unwrap();
        let loaded = read_mp8_outdated_projection_from_entry(
            &entry_path,
            "demo",
            content_id,
            &highest_policy,
        )
        .expect("complete MP8 projection must load");
        assert_eq!(loaded.versions, vec!["1.0.0", "1.5.0"]);
        assert_eq!(
            loaded.dist_tags.get("latest").map(String::as_str),
            Some("1.5.0")
        );
    }

    #[tokio::test]
    async fn outdated_warm_probe_rejects_incomplete_mp8_projection_and_detects_newer_wanted() {
        use super::{
            DependencyEntry, LockfileRootIndex, MetadataJob, MetadataRoute, PlannedOutdatedJob,
            WarmupProbeResult, execute_outdated_job, metadata_cache_entry_path,
            outdated_projection_path, plan_outdated_result, probe_warm_job,
            resolve_outdated_from_projection,
        };
        use axum::{Router, http::HeaderMap, http::header::CACHE_CONTROL, routing::get};
        use lpm_registry::RegistryClient;

        let app = Router::new().route(
            "/covered-range-pkg",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(CACHE_CONTROL, "public, max-age=300".parse().unwrap());
                (
                    headers,
                    axum::Json(serde_json::json!({
                        "name": "covered-range-pkg",
                        "dist-tags": { "latest": "1.5.0" },
                        "versions": {
                            "1.0.0": { "name": "covered-range-pkg", "version": "1.0.0" },
                            "1.5.0": { "name": "covered-range-pkg", "version": "1.5.0" }
                        }
                    })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .without_metadata_memory_cache();
        let deps = vec![DependencyEntry {
            name: "covered-range-pkg".into(),
            lookup_name: "covered-range-pkg".into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::PublicNpm,
        }];
        let job = MetadataJob {
            lookup_name: "covered-range-pkg".into(),
            route: MetadataRoute::PublicNpm,
            dependency_indices: vec![0],
        };
        let policy = lpm_resolver::ResolverPolicy::default();

        // Populate the authoritative cache entry first, then remove the
        // outdated projection and place an incomplete MP8 resolver projection
        // containing only `1.0.0` with `covered_ranges: ["^1.0.0"]`.
        let _ = execute_outdated_job(&client, &policy, &deps, &job, false)
            .await
            .unwrap();
        client.flush_pending_cache_writes().await;

        let entry_path = metadata_cache_entry_path(
            cache_dir.path(),
            "npm-direct",
            client.npm_registry_url(),
            "covered-range-pkg",
        );
        let content_id = lpm_registry::valid_metadata_cache_content_id(&entry_path, None)
            .expect("authoritative cache entry must be fresh");
        let _ = std::fs::remove_file(outdated_projection_path(&entry_path));
        let incomplete_mp8 = build_mp8_projection_bytes(
            content_id,
            false,
            &["^1.0.0"],
            &["1.0.0"],
            &[("latest", "1.0.0")],
        );
        std::fs::write(entry_path.with_extension("projection"), &incomplete_mp8).unwrap();

        assert!(
            matches!(
                probe_warm_job(&client, &policy, &job).await,
                WarmupProbeResult::Cold
            ),
            "warm probe must reject incomplete MP8 projection even when covered_ranges contains ^1.0.0"
        );

        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "covered-range-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "covered-range-pkg".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "covered-range-pkg".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );
        let roots = LockfileRootIndex::new(Some(&lockfile));

        let planned = execute_outdated_job(&client, &policy, &deps, &job, true)
            .await
            .unwrap();
        let row = match &planned {
            PlannedOutdatedJob::Compact(projection) => {
                resolve_outdated_from_projection(projection, &deps[0], &roots, &policy)
                    .expect("compact projection should resolve")
                    .unwrap()
            }
            PlannedOutdatedJob::Full(metadata, allowed) => {
                plan_outdated_result(&deps[0], metadata, allowed, &roots, &policy).unwrap()
            }
        };
        assert_eq!(row.current, "1.0.0");
        assert_eq!(row.wanted, "1.5.0");
        assert_eq!(row.latest, "1.5.0");
        assert!(
            row.outdated,
            "package at 1.0.0 must be reported outdated when 1.5.0 exists"
        );

        server.abort();
    }

    #[tokio::test]
    async fn warmup_probe_does_not_bypass_release_age_hydration_for_job_zero() {
        use super::{
            DependencyEntry, MetadataJob, MetadataRoute, WarmupProbeResult, execute_outdated_job,
            probe_warm_job,
        };
        use axum::{Router, http::HeaderMap, http::header::CACHE_CONTROL, routing::get};
        use lpm_registry::RegistryClient;

        let recent_modified = jiff::Timestamp::now().to_string();
        let recent_for_route = recent_modified.clone();
        let app = Router::new().route(
            "/warmup-age-pkg",
            get(move || {
                let recent_modified = recent_for_route.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(CACHE_CONTROL, "public, max-age=300".parse().unwrap());
                    (
                        headers,
                        axum::Json(serde_json::json!({
                            "name": "warmup-age-pkg",
                            "modified": recent_modified,
                            "dist-tags": { "latest": "1.1.0" },
                            "versions": {
                                "1.0.0": { "name": "warmup-age-pkg", "version": "1.0.0" },
                                "1.1.0": { "name": "warmup-age-pkg", "version": "1.1.0" }
                            }
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .without_metadata_memory_cache();
        let deps = vec![DependencyEntry {
            name: "warmup-age-pkg".into(),
            lookup_name: "warmup-age-pkg".into(),
            version_range: "^1.0.0".into(),
            manifest_range: "^1.0.0".into(),
            section: "dependencies",
            route: MetadataRoute::PublicNpm,
        }];
        let job = MetadataJob {
            lookup_name: "warmup-age-pkg".into(),
            route: MetadataRoute::PublicNpm,
            dependency_indices: vec![0],
        };

        // Populate a fresh on-disk OutdatedProjection without release times.
        let no_age_policy = lpm_resolver::ResolverPolicy::default();
        let _ = execute_outdated_job(&client, &no_age_policy, &deps, &job, false)
            .await
            .unwrap();
        client.flush_pending_cache_writes().await;

        assert!(
            matches!(
                probe_warm_job(&client, &no_age_policy, &job).await,
                WarmupProbeResult::Projected(_)
            ),
            "without release-age cutoff, warm projection should reuse Projected"
        );

        let age_policy =
            lpm_resolver::ResolverPolicy::new(86_400, lpm_resolver::TrustPolicyMode::Off);
        assert!(
            !matches!(
                probe_warm_job(&client, &age_policy, &job).await,
                WarmupProbeResult::Projected(_)
            ),
            "with minimumReleaseAge active, job 0 must not return Projected and skip release-time hydration"
        );

        server.abort();
    }
}
