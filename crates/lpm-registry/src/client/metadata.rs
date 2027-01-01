#[cfg(test)]
mod batch_hint_tests;

use super::state::CachedRegistrySigningKeys;
use super::*;

mod preferred;
pub(super) mod version_selection;

pub use preferred::LocalProjectionProbeRequest;

/// Encode a scoped npm package name (`@scope/name`) as `@scope%2fname` for
/// registry HTTP packument requests and cache keys.
pub(super) fn npm_packument_url(base_url: &str, name: &str) -> String {
    let base_url = base_url.trim_end_matches('/');
    if name.starts_with('@') && name.contains('/') {
        let encoded = name.replacen('/', "%2f", 1);
        format!("{base_url}/{encoded}")
    } else {
        format!("{base_url}/{name}")
    }
}

/// Caller-supplied hints from an already-validated abbreviated packument that
/// allow public npm age-only release-time hydration to fetch just the tail
/// (`206 Partial Content`) of multi-MB full packuments with fail-closed checks.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseTimeSuffixHint<'a> {
    pub expected_modified: &'a str,
    pub known_versions: &'a [&'a str],
}

#[derive(Clone, Copy, Debug)]
pub(super) enum SuffixRangeStrategy<'a> {
    FromAbbreviated(ReleaseTimeSuffixHint<'a>),
    ForRequestedVersions {
        expected_modified: Option<&'a str>,
        required_versions: &'a [&'a str],
        range_bytes: usize,
    },
    /// The release times of the pinned `versions`, for the release-age
    /// policy: suffixes widen until one holds the top-level `time` map, a map
    /// that omits a version settles the lookup, and the whole document is
    /// read only when the registry sends it unasked.
    ListingVersions {
        versions: &'a [&'a str],
    },
}

/// Suffix sizes for [`SuffixRangeStrategy::ListingVersions`]: most `time` maps
/// begin within 64 KiB of the packument's end, those of packages with
/// thousands of versions within 256 KiB, with room to grow before 1 MiB.
const LISTING_VERSIONS_RANGE_BYTES: usize = 64 * 1024;
const LISTING_VERSIONS_WIDER_RANGE_BYTES: &[usize] = &[256 * 1024, 1024 * 1024];

impl<'a> SuffixRangeStrategy<'a> {
    /// The suffix to read first, and the wider ones to read in turn while a
    /// suffix starts after the document's `time` map begins.
    fn range_bytes(&self) -> Option<(usize, &'static [usize])> {
        match *self {
            Self::FromAbbreviated(hint) => (hint.known_versions.len()
                >= super::release_time_stream::SUFFIX_RANGE_MIN_VERSIONS)
                .then(|| {
                    (
                        super::release_time_stream::compute_suffix_range_bytes(
                            hint.known_versions.len(),
                        ),
                        &[][..],
                    )
                }),
            Self::ForRequestedVersions {
                required_versions,
                range_bytes,
                ..
            } => (!required_versions.is_empty()).then_some((range_bytes, &[][..])),
            Self::ListingVersions { versions } => (!versions.is_empty()).then_some((
                LISTING_VERSIONS_RANGE_BYTES,
                LISTING_VERSIONS_WIDER_RANGE_BYTES,
            )),
        }
    }

    fn expected_modified(&self) -> Option<&'a str> {
        match *self {
            Self::FromAbbreviated(hint) => Some(hint.expected_modified),
            Self::ForRequestedVersions {
                expected_modified, ..
            } => expected_modified,
            Self::ListingVersions { .. } => None,
        }
    }

    fn required_versions(&self) -> &'a [&'a str] {
        match *self {
            Self::FromAbbreviated(hint) => hint.known_versions,
            Self::ForRequestedVersions {
                required_versions, ..
            } => required_versions,
            Self::ListingVersions { versions } => versions,
        }
    }

    /// Whether a verified `time` map that omits a required version answers
    /// the lookup, instead of sending it on to the whole document.
    fn settled_by_any_verified_map(&self) -> bool {
        matches!(self, Self::ListingVersions { .. })
    }

    /// Whether the whole document is requested when no suffix answered. A
    /// version lookup has a cheaper fallback in the package's history.
    fn requests_whole_document(&self) -> bool {
        !matches!(self, Self::ListingVersions { .. })
    }

    /// Whether a suffix's answer is on disk before the lookup returns. Each
    /// pinned version of a package runs its own lookup, and without a command
    /// memory cache the next one finds the first one's answer only there.
    fn writes_answer_before_returning(&self) -> bool {
        matches!(self, Self::ListingVersions { .. })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MetadataCachePolicy {
    UseFresh,
    Revalidate,
    Reload,
}

/// Coalesce concurrent packument fetches for one cache key.
///
/// Concurrent installs in one process (recursive workspace targets)
/// resolve heavily overlapping dependency trees; without coalescing,
/// every install re-fetches the same packument over the network at the
/// same moment and none of them can hit the shared disk cache. The
/// first caller through this guard fetches and writes the cache; every
/// waiter re-reads the cache after acquiring the guard and turns into
/// a cache hit.
struct MetadataFetchFlight {
    mutex: Arc<tokio::sync::Mutex<()>>,
    completions: std::sync::atomic::AtomicU64,
}

struct MetadataFetchFlightToken {
    flight: Arc<MetadataFetchFlight>,
    before_gen: u64,
}

impl MetadataFetchFlightToken {
    async fn lock(self) -> MetadataFetchFlightGuard {
        let (guard, waited) = match Arc::clone(&self.flight.mutex).try_lock_owned() {
            Ok(guard) => (guard, false),
            Err(_) => (Arc::clone(&self.flight.mutex).lock_owned().await, true),
        };
        let observed_gen = self
            .flight
            .completions
            .load(std::sync::atomic::Ordering::Acquire);
        MetadataFetchFlightGuard {
            flight: self.flight,
            _guard: guard,
            waited,
            before_gen: self.before_gen,
            observed_gen,
        }
    }
}

struct MetadataFetchFlightGuard {
    flight: Arc<MetadataFetchFlight>,
    _guard: tokio::sync::OwnedMutexGuard<()>,
    waited: bool,
    before_gen: u64,
    observed_gen: u64,
}

impl MetadataFetchFlightGuard {
    fn should_recheck_disk(&self) -> bool {
        self.waited || self.observed_gen != self.before_gen
    }
}

impl Drop for MetadataFetchFlightGuard {
    fn drop(&mut self) {
        // Bump while `_guard` is still held (struct fields drop after `Drop::drop`)
        // so any subsequent `try_lock_owned` observes the incremented generation.
        self.flight
            .completions
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

fn metadata_fetch_flight_entry(cache_key: &str) -> Arc<MetadataFetchFlight> {
    static FLIGHTS: std::sync::OnceLock<
        std::sync::Mutex<super::state::WeakEntryMap<String, MetadataFetchFlight>>,
    > = std::sync::OnceLock::new();
    let mut flights = FLIGHTS
        .get_or_init(|| std::sync::Mutex::new(super::state::WeakEntryMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    flights.get_or_insert(cache_key, || {
        Arc::new(MetadataFetchFlight {
            mutex: Arc::new(tokio::sync::Mutex::new(())),
            completions: std::sync::atomic::AtomicU64::new(0),
        })
    })
}

fn metadata_fetch_flight_token(cache_key: &str) -> MetadataFetchFlightToken {
    let flight = metadata_fetch_flight_entry(cache_key);
    let before_gen = flight
        .completions
        .load(std::sync::atomic::Ordering::Acquire);
    MetadataFetchFlightToken { flight, before_gen }
}

async fn metadata_fetch_flight_guard(cache_key: &str) -> MetadataFetchFlightGuard {
    metadata_fetch_flight_token(cache_key).lock().await
}

#[derive(serde::Deserialize)]
struct NdjsonBatchEntry {
    name: String,
    metadata: PackageMetadata,
}

#[derive(serde::Deserialize)]
struct JsonBatchResponse {
    packages: Option<LenientJsonBatchPackages>,
}

struct LenientJsonBatchPackages(Vec<(String, PackageMetadata)>);

impl<'de> serde::Deserialize<'de> for LenientJsonBatchPackages {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PackagesVisitor;

        impl<'de> serde::de::Visitor<'de> for PackagesVisitor {
            type Value = LenientJsonBatchPackages;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map of package names to metadata")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut packages = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(name) = map.next_key::<String>()? {
                    let raw = map.next_value::<&'de serde_json::value::RawValue>()?;
                    if let Ok(metadata) = serde_json::from_str::<PackageMetadata>(raw.get()) {
                        packages.push((name, metadata));
                    }
                }
                Ok(LenientJsonBatchPackages(packages))
            }
        }

        deserializer.deserialize_map(PackagesVisitor)
    }
}

struct NdjsonBatchEntryStream {
    response: reqwest::Response,
    cache_entries: bool,
    cache_directive: MetadataCacheDirective,
    cache_principal: String,
    allowed_names: Option<std::collections::HashSet<String>>,
    buffer: Vec<u8>,
    consumed: usize,
    scan_from: usize,
    bytes_read: u64,
    chunks_read: u64,
    json_parse_ns: u128,
    cache_write_ns: u128,
    received: usize,
    finished: bool,
    finish_logged: bool,
}

impl NdjsonBatchEntryStream {
    fn new(
        response: reqwest::Response,
        cache_entries: bool,
        cache_principal: String,
        allowed_names: Option<std::collections::HashSet<String>>,
    ) -> Result<Self, LpmError> {
        if let Some(declared) = response.content_length()
            && declared as usize > MAX_METADATA_BYTES
        {
            return Err(LpmError::Registry(format!(
                "NDJSON batch: declared body length {declared} exceeds cap {MAX_METADATA_BYTES}"
            )));
        }
        let cache_directive = RegistryClient::metadata_cache_directive(response.headers());
        Ok(Self {
            response,
            cache_entries,
            cache_directive,
            cache_principal,
            allowed_names,
            buffer: Vec::new(),
            consumed: 0,
            scan_from: 0,
            bytes_read: 0,
            chunks_read: 0,
            json_parse_ns: 0,
            cache_write_ns: 0,
            received: 0,
            finished: false,
            finish_logged: false,
        })
    }

    async fn next(
        &mut self,
        client: &RegistryClient,
    ) -> Result<Option<(String, PackageMetadata)>, LpmError> {
        loop {
            if let Some(entry) = self.next_buffered_entry(client)? {
                return Ok(Some(entry));
            }
            if self.finished {
                self.record_finished();
                return Ok(None);
            }
            self.compact_consumed_buffer();
            match self.response.chunk().await {
                Ok(None) => {
                    self.finished = true;
                    self.scan_from = 0;
                }
                Ok(Some(chunk)) => {
                    self.chunks_read += 1;
                    self.bytes_read += chunk.len() as u64;
                    if (self.bytes_read as usize) > MAX_METADATA_BYTES {
                        return Err(LpmError::Registry(format!(
                            "NDJSON batch: streamed body exceeded cap {MAX_METADATA_BYTES} \
                             (after {} chunks)",
                            self.chunks_read
                        )));
                    }
                    self.buffer.extend_from_slice(&chunk);
                }
                Err(e) => {
                    let chain: Vec<String> =
                        std::iter::successors(Some(&e as &dyn std::error::Error), |e| e.source())
                            .map(|e| e.to_string())
                            .collect();
                    return Err(LpmError::Network(format!(
                        "NDJSON read error after {} chunks / {} bytes (parse: {:.1}ms, cache_write: {:.1}ms): {} cause(s): {}",
                        self.chunks_read,
                        self.bytes_read,
                        self.json_parse_ns as f64 / 1_000_000.0,
                        self.cache_write_ns as f64 / 1_000_000.0,
                        chain.len(),
                        chain.join(" <- "),
                    )));
                }
            }
        }
    }

    fn next_buffered_entry(
        &mut self,
        client: &RegistryClient,
    ) -> Result<Option<(String, PackageMetadata)>, LpmError> {
        loop {
            if self.finished {
                let remaining = &self.buffer[self.consumed..];
                if !remaining.iter().any(|byte| !byte.is_ascii_whitespace()) {
                    self.consumed = self.buffer.len();
                    return Ok(None);
                }
                let start = self.consumed;
                let end = self.buffer.len();
                self.consumed = end;
                return self.parse_entry_bytes(client, start, end, false);
            }

            let search_slice = &self.buffer[self.scan_from..];
            let Some(rel_pos) = search_slice.iter().position(|&b| b == b'\n') else {
                self.scan_from = self.buffer.len();
                return Ok(None);
            };
            let newline_pos = self.scan_from + rel_pos;
            let line_start = self.consumed;
            self.consumed = newline_pos + 1;
            self.scan_from = self.consumed;
            if line_start == newline_pos {
                continue;
            }
            if let Some(entry) = self.parse_entry_bytes(client, line_start, newline_pos, true)? {
                return Ok(Some(entry));
            }
        }
    }

    fn compact_consumed_buffer(&mut self) {
        if self.consumed == 0 {
            return;
        }
        let remaining = self.buffer.len() - self.consumed;
        self.buffer.copy_within(self.consumed.., 0);
        self.buffer.truncate(remaining);
        self.scan_from = self.scan_from.saturating_sub(self.consumed);
        self.consumed = 0;
    }

    fn parse_entry_bytes(
        &mut self,
        client: &RegistryClient,
        start: usize,
        end: usize,
        invalid_utf8_is_error: bool,
    ) -> Result<Option<(String, PackageMetadata)>, LpmError> {
        let parse_start = std::time::Instant::now();
        let line = match std::str::from_utf8(&self.buffer[start..end]) {
            Ok(line) => line,
            Err(error) if invalid_utf8_is_error => {
                return Err(LpmError::Registry(format!("NDJSON UTF-8 error: {error}")));
            }
            Err(_) => return Ok(None),
        };
        let parsed: Option<NdjsonBatchEntry> = serde_json::from_str(line).ok();
        let parse_elapsed = parse_start.elapsed();
        self.json_parse_ns += parse_elapsed.as_nanos();
        crate::timing::record_parse(parse_elapsed);

        let Some(entry) = parsed else {
            return Ok(None);
        };
        let name = entry.name;
        let meta = entry.metadata;
        if self
            .allowed_names
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&name))
        {
            tracing::debug!("skipping unrequested NDJSON metadata entry: {name}");
            return Ok(None);
        }
        if !batch_metadata_entry_matches_name(&name, &meta) {
            tracing::debug!(
                "skipping NDJSON metadata entry with mismatched package name: requested {name}, metadata {}",
                meta.name
            );
            return Ok(None);
        }

        if self.cache_entries {
            let cache_key =
                client.batch_metadata_cache_key_for_principal(&name, &self.cache_principal);
            let write_start = std::time::Instant::now();
            client.write_metadata_cache_with_directive(
                &cache_key,
                &meta,
                None,
                self.cache_directive,
            );
            self.cache_write_ns += write_start.elapsed().as_nanos();
        }
        self.received += 1;
        // A deep batch can include a package already selected by this command.
        // Keep that selection's metadata even if the registry changed meanwhile.
        let meta = client
            .npm_metadata_memory_cache(&name, &crate::UpstreamRoute::LpmWorker)
            .map_or(meta, |snapshot| snapshot.as_ref().clone());
        Ok(Some((name, meta)))
    }

    fn record_finished(&mut self) {
        if self.finish_logged {
            return;
        }
        self.finish_logged = true;
        tracing::debug!(
            "batch metadata (NDJSON): received {} — json_parse: {:.2}ms, cache_write: {:.2}ms",
            self.received,
            self.json_parse_ns as f64 / 1_000_000.0,
            self.cache_write_ns as f64 / 1_000_000.0,
        );
    }
}

/// Incremental view over a Worker batch metadata response.
///
/// For NDJSON responses, each call to [`Self::next`] reads only as far as the
/// next complete metadata entry. JSON fallback responses are parsed eagerly and
/// then yielded from memory.
pub struct BatchMetadataEntryStream<'a> {
    client: &'a RegistryClient,
    inner: BatchMetadataEntryStreamInner,
    rpc_start: std::time::Instant,
    rpc_recorded: bool,
}

enum BatchMetadataEntryStreamInner {
    Ndjson(Box<NdjsonBatchEntryStream>),
    Json(std::vec::IntoIter<(String, PackageMetadata)>),
}

impl BatchMetadataEntryStream<'_> {
    pub fn next<'fut>(
        &'fut mut self,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<(String, PackageMetadata)>, LpmError>> {
        Box::pin(async move {
            let client = self.client;
            let result = match &mut self.inner {
                BatchMetadataEntryStreamInner::Ndjson(stream) => stream.next(client).await,
                BatchMetadataEntryStreamInner::Json(entries) => Ok(entries.next()),
            };
            match result {
                Ok(None) => {
                    self.record_rpc_once();
                    Ok(None)
                }
                Ok(Some(entry)) => Ok(Some(entry)),
                Err(error) => {
                    self.record_rpc_once();
                    Err(error)
                }
            }
        })
    }

    fn ndjson(
        client: &RegistryClient,
        response: reqwest::Response,
        rpc_start: std::time::Instant,
        cache_entries: bool,
        cache_principal: String,
        allowed_names: Option<std::collections::HashSet<String>>,
    ) -> Result<BatchMetadataEntryStream<'_>, LpmError> {
        Ok(BatchMetadataEntryStream {
            client,
            inner: BatchMetadataEntryStreamInner::Ndjson(Box::new(NdjsonBatchEntryStream::new(
                response,
                cache_entries,
                cache_principal,
                allowed_names,
            )?)),
            rpc_start,
            rpc_recorded: false,
        })
    }

    fn json(
        client: &RegistryClient,
        entries: std::vec::IntoIter<(String, PackageMetadata)>,
        rpc_start: std::time::Instant,
    ) -> BatchMetadataEntryStream<'_> {
        BatchMetadataEntryStream {
            client,
            inner: BatchMetadataEntryStreamInner::Json(entries),
            rpc_start,
            rpc_recorded: false,
        }
    }

    fn record_rpc_once(&mut self) {
        if self.rpc_recorded {
            return;
        }
        crate::timing::record_rpc(self.rpc_start.elapsed());
        self.rpc_recorded = true;
    }
}

impl Drop for BatchMetadataEntryStream<'_> {
    fn drop(&mut self) {
        self.record_rpc_once();
    }
}

fn batch_metadata_entry_matches_name(name: &str, meta: &PackageMetadata) -> bool {
    meta.name == name && meta.versions.values().all(|version| version.name == name)
}

fn merge_batch_package_metadata(existing: &mut PackageMetadata, incoming: PackageMetadata) {
    let latest_hint = incoming
        .latest_version_hint()
        .or_else(|| existing.latest_version_hint())
        .map(str::to_owned);
    existing.latest_hint = crate::LatestVersionHint::Merged(latest_hint);
    let incoming_latest_version = incoming.latest_version;
    existing.description = incoming.description.or_else(|| existing.description.take());
    existing.modified = incoming.modified.or_else(|| existing.modified.take());
    existing.downloads = incoming.downloads.or(existing.downloads);
    existing.distribution_mode = incoming
        .distribution_mode
        .or_else(|| existing.distribution_mode.take());
    existing.package_type = incoming
        .package_type
        .or_else(|| existing.package_type.take());
    existing.ecosystem = incoming.ecosystem.or_else(|| existing.ecosystem.take());
    existing.dist_tags.extend(incoming.dist_tags);
    existing.versions.extend(incoming.versions);
    existing.time.extend(incoming.time);

    if let Some(latest) = highest_metadata_version(&existing.versions) {
        existing
            .dist_tags
            .insert("latest".to_string(), latest.clone());
        existing.latest_version = Some(latest);
    } else if existing.latest_version.is_none() {
        existing.latest_version = incoming_latest_version;
    }
}

fn highest_metadata_version(
    versions: &std::collections::HashMap<String, VersionMetadata>,
) -> Option<String> {
    versions
        .keys()
        .filter_map(|version| {
            lpm_semver::Version::parse(version)
                .ok()
                .map(|parsed| (parsed, version))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, version)| version.clone())
}

/// A package whose full history exceeded the size cap for selecting one
/// version from it. Exact lookups then read the version document directly.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct OversizedHistory {
    pub(super) cap: u64,
    pub(super) observed_at_unix: u64,
}

/// Histories almost never shrink, so the marker outlives the metadata cache's
/// freshness window. A weekly retry bounds one written for a history that did.
const OVERSIZED_HISTORY_RETRY_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);

impl OversizedHistory {
    fn observed_now() -> Self {
        Self {
            cap: MAX_VERSION_METADATA_BYTES as u64,
            observed_at_unix: unix_now_secs(),
        }
    }

    /// A history over a cap at least as large as today's is still over it.
    fn applies(&self) -> bool {
        self.cap >= MAX_VERSION_METADATA_BYTES as u64
            && unix_now_secs().saturating_sub(self.observed_at_unix)
                < OVERSIZED_HISTORY_RETRY_AFTER.as_secs()
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// RFC 9110 §8.8.3.2 weak ETag comparison.
///
/// Cloudflare/npm returns `W/"<tag>"` on compressed 200 responses and `"<tag>"`
/// on 304 Not Modified responses for the same representation.
#[inline]
fn etags_weak_match(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) => {
            a.strip_prefix("W/").unwrap_or(a) == b.strip_prefix("W/").unwrap_or(b)
        }
        (None, None) => true,
        _ => false,
    }
}

fn version_doc_has_immutable_dist(name: &str, version: &str, metadata: &PackageMetadata) -> bool {
    package_metadata_matches_version_doc(name, version, metadata)
        && metadata
            .versions
            .get(version)
            .and_then(|v| v.dist.as_ref())
            .is_some_and(|d| d.integrity.is_some() && d.tarball.is_some())
}

impl RegistryClient {
    fn metadata_cache_key_for_origin(
        &self,
        namespace: &str,
        registry_url: &str,
        name: &str,
        bearer: Option<&str>,
    ) -> String {
        let principal =
            bearer_principal_fingerprint(bearer, self.http.identity_fp_for_url(registry_url));
        Self::metadata_cache_key_for_principal(namespace, registry_url, &principal, name)
    }

    pub(super) fn metadata_cache_key_for_principal(
        namespace: &str,
        registry_url: &str,
        principal: &str,
        name: &str,
    ) -> String {
        use std::fmt::Write as _;

        let mut key = String::with_capacity(
            namespace.len() + registry_url.len() + principal.len() + name.len() + 32,
        );
        write!(key, "{namespace}:{}:", registry_url.len())
            .expect("writing registry length to a String cannot fail");
        key.push_str(registry_url);
        key.push(':');
        key.push_str(principal);
        key.push(':');
        key.push_str(name);
        key
    }

    pub(super) fn lpm_metadata_cache_key(&self, name: &str) -> Result<String, LpmError> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        Ok(self.metadata_cache_key_for_origin("lpm", &self.base_url, name, bearer.as_deref()))
    }

    pub(super) fn npm_worker_metadata_cache_key(&self, name: &str) -> Result<String, LpmError> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        Ok(self.metadata_cache_key_for_origin(
            "npm-worker",
            &self.base_url,
            name,
            bearer.as_deref(),
        ))
    }

    pub(super) fn npm_direct_metadata_cache_key(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_access_cache_key("npm-direct", name, access)
    }

    pub(super) fn npm_direct_version_metadata_cache_key(
        &self,
        name: &str,
        version: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_version_metadata_cache_key("npm-direct-version", name, version, access)
    }

    pub(super) fn npm_selected_history_cache_key(
        &self,
        name: &str,
        version: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_version_metadata_cache_key("npm-direct-selected-full", name, version, access)
    }

    fn npm_version_metadata_cache_key(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        let mut document = String::with_capacity(name.len() + version.len() + 1);
        document.push_str(name);
        document.push('@');
        document.push_str(version);
        self.npm_access_cache_key(namespace, &document, access)
    }

    pub(super) fn npm_worker_full_metadata_cache_key(
        &self,
        name: &str,
    ) -> Result<String, LpmError> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        Ok(self.metadata_cache_key_for_origin(
            "npm-worker-full",
            &self.base_url,
            name,
            bearer.as_deref(),
        ))
    }

    pub(super) fn npm_direct_full_metadata_cache_key(&self, name: &str) -> String {
        self.metadata_cache_key_for_origin("npm-direct-full", &self.npm_registry_url, name, None)
    }

    pub(super) fn npm_direct_full_resolver_metadata_cache_key(&self, name: &str) -> String {
        self.metadata_cache_key_for_origin(
            "npm-direct-full-resolver",
            &self.npm_registry_url,
            name,
            None,
        )
    }

    pub(super) fn npm_custom_full_resolver_metadata_cache_key(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Option<String> {
        let destination = RequestDestination::parse(&npm_packument_url(base_url, name)).ok()?;
        let url = destination.as_str();
        Some(format!(
            "npm-full-resolver:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        ))
    }

    pub(super) fn npm_worker_release_times_cache_key(
        &self,
        name: &str,
    ) -> Result<String, LpmError> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        Ok(self.metadata_cache_key_for_origin(
            "npm-worker-release-times",
            &self.base_url,
            name,
            bearer.as_deref(),
        ))
    }

    pub(super) fn npm_direct_release_times_cache_key(&self, name: &str) -> String {
        self.metadata_cache_key_for_origin(
            "npm-direct-release-times",
            &self.npm_registry_url,
            name,
            None,
        )
    }

    pub(super) fn batch_metadata_cache_key(&self, name: &str) -> Option<String> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired).ok()?;
        let principal = bearer_principal_fingerprint(
            bearer.as_deref(),
            self.http.identity_fp_for_url(&self.base_url),
        );
        Some(self.batch_metadata_cache_key_for_principal(name, &principal))
    }

    fn batch_metadata_cache_key_for_principal(&self, name: &str, principal: &str) -> String {
        if name.starts_with("@lpm.dev/") {
            Self::metadata_cache_key_for_principal("lpm", &self.base_url, principal, name)
        } else {
            Self::metadata_cache_key_for_principal("npm-worker", &self.base_url, principal, name)
        }
    }

    fn validate_package_metadata_identity(
        requested_name: &str,
        metadata: PackageMetadata,
        source: &str,
    ) -> Result<PackageMetadata, LpmError> {
        if batch_metadata_entry_matches_name(requested_name, &metadata) {
            return Ok(metadata);
        }
        Err(LpmError::Registry(format!(
            "{source} returned metadata for unexpected package '{}' when requesting '{requested_name}'",
            metadata.name
        )))
    }

    pub(super) fn apply_worker_metadata_http_version(
        &self,
        req: reqwest::RequestBuilder,
        url: &str,
    ) -> reqwest::RequestBuilder {
        if !self.should_try_worker_metadata_http3(url) {
            return req;
        }
        Self::apply_http3_request_version(req)
    }

    fn should_try_worker_metadata_http3(&self, url: &str) -> bool {
        if !self.worker_metadata_http3_enabled {
            return false;
        }
        if self.base_url_origin != DEFAULT_REGISTRY_URL {
            return false;
        }
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return false;
        };
        if parsed.scheme() != "https"
            || parsed.origin().ascii_serialization() != DEFAULT_REGISTRY_URL
        {
            return false;
        }
        // Per-origin TLS overrides on the default Worker origin must use the
        // origin-aware HTTP/2 client so transport identity matches cache keys.
        if let Some(origin_key) = OriginKey::from_parsed_url(&parsed)
            && self.http.tls_overrides.per_origin.contains_key(&origin_key)
        {
            return false;
        }
        true
    }

    async fn worker_metadata_http3_client_for(
        &self,
        url: &str,
    ) -> Result<Option<reqwest::Client>, LpmError> {
        if !self.should_try_worker_metadata_http3(url) {
            return Ok(None);
        }
        #[cfg(feature = "experimental-http3")]
        {
            let mut guard = self.worker_metadata_http3_client.lock().await;
            if let Some(client) = guard.as_ref() {
                return Ok(Some(client.clone()));
            }
            let client =
                Self::build_worker_metadata_http3_client_with_tls(&self.http.tls_overrides)?;
            *guard = Some(client.clone());
            Ok(Some(client))
        }
        #[cfg(not(feature = "experimental-http3"))]
        {
            Ok(None)
        }
    }

    #[cfg(feature = "experimental-http3")]
    fn apply_http3_request_version(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.version(reqwest::Version::HTTP_3)
    }

    #[cfg(not(feature = "experimental-http3"))]
    fn apply_http3_request_version(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req
    }

    #[cfg(test)]
    pub(super) async fn build_worker_metadata_get(
        &self,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, LpmError> {
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        self.build_worker_metadata_get_with_bearer(url, bearer.as_deref())
            .await
    }

    pub(super) async fn build_worker_metadata_get_with_bearer(
        &self,
        url: &str,
        bearer: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, LpmError> {
        if let Some(client) = self.worker_metadata_http3_client_for(url).await? {
            let mut req = client.get(url);
            if let Some(bearer) = bearer {
                req = req.bearer_auth(bearer);
            }
            return Ok(Self::apply_http3_request_version(req));
        }
        // Callers convert this builder into a `Request` and send via the manual-redirect
        // transport, so using lane 0 avoids initializing the General client pool.
        let mut req = self
            .http
            .for_url_pool(url, super::http::ClientPool::ManualRedirect(0))
            .await?
            .get(url);
        if let Some(bearer) = bearer {
            req = req.bearer_auth(bearer);
        }
        Ok(self.apply_worker_metadata_http_version(req, url))
    }

    async fn build_worker_metadata_post(
        &self,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, LpmError> {
        if let Some(client) = self.worker_metadata_http3_client_for(url).await? {
            return Ok(Self::apply_http3_request_version(client.post(url)));
        }
        // Callers convert this builder into a `Request` and send via the manual-redirect
        // transport, so using lane 0 avoids initializing the General client pool.
        Ok(self
            .http
            .for_url_pool(url, super::http::ClientPool::ManualRedirect(0))
            .await?
            .post(url))
    }

    fn build_direct_get_request(
        destination: &RequestDestination,
        accept: &'static str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        cache_validator: Option<&CacheValidator>,
    ) -> Result<reqwest::Request, LpmError> {
        let mut request = reqwest::Request::new(reqwest::Method::GET, destination.as_url().clone());
        request.headers_mut().insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static(accept),
        );
        apply_npmrc_auth_to_request(&mut request, destination, auth)?;
        if let Some(etag) = cache_validator.and_then(|validator| validator.etag.as_deref())
            && let Ok(value) = reqwest::header::HeaderValue::from_str(etag)
        {
            request
                .headers_mut()
                .insert(reqwest::header::IF_NONE_MATCH, value);
        }
        Ok(request)
    }

    fn apply_cached_etag(
        req: reqwest::RequestBuilder,
        cache_validator: Option<&CacheValidator>,
    ) -> reqwest::RequestBuilder {
        if let Some(etag) = cache_validator.and_then(|validator| validator.etag.as_deref()) {
            req.header("If-None-Match", etag)
        } else {
            req
        }
    }

    fn response_etag(response: &reqwest::Response) -> Option<String> {
        response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    fn identify_empty_metadata_not_found(name: &str, error: LpmError) -> LpmError {
        match error {
            LpmError::NotFound(detail) if detail.trim().is_empty() => LpmError::NotFound(format!(
                "package '{name}' was not found in the npm registry. Check the package name."
            )),
            LpmError::RegistryHttp(mut answer) => {
                if answer.subject.is_none() {
                    answer.subject = Some(name.to_owned());
                }
                if answer.status == 404 && !answer.message_from_registry {
                    answer.message = format!("package '{name}' was not found in the npm registry");
                }
                LpmError::RegistryHttp(answer)
            }
            error => error,
        }
    }

    #[inline]
    fn release_times_match_expected_modified(
        metadata: &ReleaseTimeMetadata,
        expected_modified: Option<&str>,
    ) -> bool {
        expected_modified.is_none_or(|expected| {
            metadata.time.get("modified").map(String::as_str) == Some(expected)
        })
    }

    fn validate_release_time_metadata(
        name: &str,
        metadata: ReleaseTimeMetadata,
    ) -> Result<ReleaseTimeMetadata, LpmError> {
        if metadata.matches_package(name) {
            return Ok(metadata);
        }
        Err(LpmError::Registry(format!(
            "registry returned release times for unexpected package '{}' when requesting '{name}'",
            metadata.name.as_deref().unwrap_or("<missing>")
        )))
    }

    fn validate_full_packument_release_time_metadata(
        name: &str,
        metadata: ReleaseTimeMetadata,
    ) -> Result<ReleaseTimeMetadata, LpmError> {
        if metadata.name.as_deref() == Some(name) {
            return Ok(metadata);
        }
        Err(LpmError::Registry(format!(
            "registry returned release times for unexpected package '{}' when requesting '{name}'",
            metadata.name.as_deref().unwrap_or("<missing>")
        )))
    }

    async fn cached_release_times_from_metadata_cache(
        &self,
        name: &str,
        metadata_cache_key: &str,
    ) -> Option<MetadataCacheEntry<ReleaseTimeMetadata>> {
        let cached = self
            .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(metadata_cache_key)
            .await?;
        (cached.value.matches_package(name) && !cached.value.time.is_empty()).then_some(cached)
    }

    pub(super) async fn send_package_metadata_request(
        &self,
        request_builder: reqwest::RequestBuilder,
    ) -> Result<MetadataResponse<'_>, LpmError> {
        self.send_package_metadata_request_with_npmrc_auth(request_builder, None)
            .await
    }

    async fn send_policy_metadata_request_on_lane<'c>(
        &'c self,
        request_builder: reqwest::RequestBuilder,
        lane: usize,
        auth: Option<&'c crate::npmrc::RegistryAuth>,
    ) -> Result<MetadataResponse<'c>, LpmError> {
        let request = request_builder
            .build()
            .map_err(|error| LpmError::Network(format!("failed to build request: {error}")))?;
        let replay = MetadataReplay::of(self, &request, MetadataRoute::PolicyLane { lane, auth });
        let response = self
            .send_built_policy_metadata_request_on_lane(request, lane, auth)
            .await?;
        Ok(MetadataResponse::new(response, replay))
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "metadata_request",
        skip_all
    )]
    pub(super) async fn send_built_policy_metadata_request_on_lane(
        &self,
        request: reqwest::Request,
        lane: usize,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<reqwest::Response, LpmError> {
        let provider = super::http::PolicyMetadataClientProvider {
            http: self.http.as_ref(),
            lane,
        };
        let response = self
            .send_request_with_retry_and_client_provider(
                request,
                None,
                auth,
                &provider,
                super::transport::FailedAnswer::Error,
            )
            .await
            .and_then(super::transport::Answered::into_response)?;
        crate::timing::record_metadata_http_version(response.version());
        Ok(response)
    }

    pub(super) async fn send_package_metadata_request_with_npmrc_auth<'c>(
        &'c self,
        request_builder: reqwest::RequestBuilder,
        auth: Option<&'c crate::npmrc::RegistryAuth>,
    ) -> Result<MetadataResponse<'c>, LpmError> {
        let request = request_builder
            .build()
            .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;
        self.send_metadata_request_with_npmrc_auth(request, auth)
            .await
    }

    pub(super) async fn send_metadata_request_with_npmrc_auth<'c>(
        &'c self,
        request: reqwest::Request,
        auth: Option<&'c crate::npmrc::RegistryAuth>,
    ) -> Result<MetadataResponse<'c>, LpmError> {
        let replay = MetadataReplay::of(self, &request, MetadataRoute::Package { auth });
        let response = self
            .send_built_package_metadata_request(request, auth)
            .await?;
        Ok(MetadataResponse::new(response, replay))
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "metadata_request",
        skip_all
    )]
    pub(super) async fn send_built_package_metadata_request(
        &self,
        request: reqwest::Request,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<reqwest::Response, LpmError> {
        let attempted_worker_http3 = request.version() == reqwest::Version::HTTP_3;
        let fallback_request = Self::worker_metadata_http3_fallback_request(&request)?;
        let client_override = if attempted_worker_http3 {
            self.worker_metadata_http3_client.lock().await.clone()
        } else {
            None
        };
        let response = match self
            .send_request_with_retry_and_npmrc_auth(request, client_override, auth)
            .await
        {
            Ok(response) => response,
            Err(error)
                if attempted_worker_http3
                    && Self::worker_metadata_http3_should_fallback(&error) =>
            {
                let Some(fallback_request) = fallback_request else {
                    return Err(error);
                };
                tracing::event!(name: "transport_fallback", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                tracing::debug!("Worker metadata HTTP/3 failed; retrying with default transport");
                self.send_request_with_retry_and_npmrc_auth(fallback_request, None, auth)
                    .await?
            }
            Err(error) => return Err(error),
        };
        crate::timing::record_metadata_http_version(response.version());
        Ok(response)
    }

    async fn send_worker_metadata_get_scoped(
        &self,
        url: &str,
        accept: Option<&str>,
        namespace: &str,
        name: &str,
        use_validator: bool,
    ) -> Result<(MetadataResponse<'_>, String, Option<CacheValidator>), LpmError> {
        self.execute_with_recovery(AuthPosture::PackageRead, || async {
            let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
            let cache_key = self.metadata_cache_key_for_origin(
                namespace,
                &self.base_url,
                name,
                bearer.as_deref(),
            );
            let cache_validator = if use_validator {
                self.read_cache_validator_async(&cache_key).await
            } else {
                None
            };
            let mut request = self
                .build_worker_metadata_get_with_bearer(url, bearer.as_deref())
                .await?;
            if let Some(accept) = accept {
                request = request.header("Accept", accept);
            }
            let request = Self::apply_cached_etag(request, cache_validator.as_ref());
            let response = self.send_package_metadata_request(request).await?;
            Ok((response, cache_key, cache_validator))
        })
        .await
    }

    pub(super) fn worker_metadata_http3_should_fallback(error: &LpmError) -> bool {
        matches!(error, LpmError::Network(_))
    }

    pub(super) fn worker_metadata_http3_fallback_request(
        request: &reqwest::Request,
    ) -> Result<Option<reqwest::Request>, LpmError> {
        if request.version() != reqwest::Version::HTTP_3 {
            return Ok(None);
        }
        let mut fallback = request.try_clone().ok_or_else(|| {
            LpmError::Network("request body cannot be retried (not cloneable)".into())
        })?;
        *fallback.version_mut() = reqwest::Version::default();
        Ok(Some(fallback))
    }

    fn npm_proxy_can_fallback_to_direct(error: &LpmError) -> bool {
        matches!(
            error,
            LpmError::AuthRequired | LpmError::UpstreamProxyEntitlementRequired { .. }
        )
    }

    async fn cached_metadata_after_304_as<T, F>(
        &self,
        cache_key: &str,
        response: &reqwest::Response,
        validator: Option<&CacheValidator>,
        is_valid: F,
    ) -> Option<MetadataCacheEntry<T>>
    where
        T: serde::de::DeserializeOwned + serde::Serialize + Send + 'static,
        F: FnOnce(&T) -> bool,
    {
        self.cached_metadata_after_304_at_generation(cache_key, response, validator, is_valid, None)
            .await
    }

    async fn cached_metadata_after_304_at_generation<T, F>(
        &self,
        cache_key: &str,
        response: &reqwest::Response,
        validator: Option<&CacheValidator>,
        is_valid: F,
        generation: Option<u64>,
    ) -> Option<MetadataCacheEntry<T>>
    where
        T: serde::de::DeserializeOwned + serde::Serialize + Send + 'static,
        F: FnOnce(&T) -> bool,
    {
        let validator_etag = validator?.etag.as_deref()?;
        let path = self.cache_path(cache_key)?;
        let (value, cached) = tokio::task::spawn_blocking(move || {
            let mut entry = super::cache::open_metadata_cache_entry(&path)?;
            let value = super::cache::decode_metadata_cache_payload::<T>(&mut entry.reader)?;
            Some((value, entry.header))
        })
        .await
        .ok()
        .flatten()?;
        let cached_etag = cached.etag.clone();
        let cached_fresh_for = cached.fresh_for;
        if cached_etag.as_deref() != Some(validator_etag) {
            return None;
        }
        if !is_valid(&value) {
            let invalidate = || self.invalidate_metadata_cache_key(cache_key);
            if let Some(generation) = generation {
                self.history_cache.with_generation(generation, invalidate);
            } else {
                invalidate();
            }
            return None;
        }
        let response_directive = Self::metadata_cache_directive(response.headers());
        let directive = response_directive.after_not_modified(&cached);
        let response_etag = Self::response_etag(response);
        let effective_etag = response_etag.as_deref().or(cached_etag.as_deref());
        let can_refresh_in_place = cached.records_validation
            && matches!(
                directive,
                MetadataCacheDirective::Store { fresh_for }
                    | MetadataCacheDirective::StoreUntilStale { fresh_for }
                    if fresh_for == cached_fresh_for
                        && etags_weak_match(effective_etag, cached_etag.as_deref())
            );
        let (value, remaining_freshness) = if can_refresh_in_place {
            let remaining = self
                .refresh_metadata_cache_freshness_at_generation_async(
                    cache_key,
                    cached_fresh_for,
                    generation,
                    super::cache::CacheRefresh::RegistryValidated {
                        stale_reuse: response_directive.stale_reuse(),
                        content_id: cached.content_id,
                    },
                )
                .unwrap_or_default();
            (value, remaining)
        } else {
            let (value, written) = self
                .write_metadata_cache_entry_async(
                    cache_key,
                    value,
                    effective_etag,
                    directive,
                    generation,
                )
                .await
                .ok()?;
            (value, written.map(|w| w.fresh_for).unwrap_or_default())
        };
        Some(MetadataCacheEntry {
            value,
            etag: response_etag.or(cached_etag),
            remaining_freshness,
        })
    }

    /// Revalidate a cached document, or the stored projection bound to it,
    /// after a 304. When the entry can be refreshed in place, a stored
    /// projection answers directly and non-projected entries decode via `R`
    /// (allowing resolver callers to skip development dependencies); rewriting
    /// decodes the full document `T` in the same blocking pass without opening
    /// the entry twice.
    pub(super) async fn cached_resolution_after_304_with_view<T, R, P>(
        &self,
        cache_key: &str,
        response: &reqwest::Response,
        validator: Option<&CacheValidator>,
        into_document: impl FnOnce(R) -> T + Send + 'static,
        document_is_valid: impl FnOnce(&T) -> bool,
        projection_is_valid: impl FnOnce(&ProjectionFacts) -> bool,
    ) -> Option<MetadataCacheEntry<CachedResolution<T, P>>>
    where
        T: serde::de::DeserializeOwned + serde::Serialize + Send + 'static,
        R: serde::de::DeserializeOwned + Send + 'static,
        P: MetadataProjection,
    {
        let validator_etag = validator?.etag.as_deref()?.to_owned();
        let path = self.cache_path(cache_key)?;
        let response_directive = Self::metadata_cache_directive(response.headers());
        let response_etag = Self::response_etag(response);
        let response_etag_for_task = response_etag.clone();

        enum Stale304Outcome<T, P> {
            InPlace {
                value: CachedResolution<T, P>,
                cached_etag: Option<String>,
                cached_fresh_for: Duration,
                content_id: u128,
            },
            Rewrite {
                document: T,
                cached_etag: Option<String>,
                directive: MetadataCacheDirective,
            },
        }

        let mutation = self.metadata_cache_mutation(&path);
        let outcome = tokio::task::spawn_blocking(move || {
            let content_revision = mutation
                .content_revision
                .load(std::sync::atomic::Ordering::Acquire);
            let mut entry = super::cache::open_metadata_cache_entry(&path)?;
            if entry.header.etag.as_deref() != Some(validator_etag.as_str()) {
                return None;
            }
            let cached_etag = entry.header.etag.clone();
            let cached_fresh_for = entry.header.fresh_for;
            let content_id = entry.header.content_id;
            let directive = response_directive.after_not_modified(&entry.header);
            let effective_etag = response_etag_for_task.as_deref().or(cached_etag.as_deref());
            let can_refresh_in_place = entry.header.records_validation
                && matches!(
                    directive,
                    MetadataCacheDirective::Store { fresh_for }
                        | MetadataCacheDirective::StoreUntilStale { fresh_for }
                        if fresh_for == cached_fresh_for
                            && etags_weak_match(effective_etag, cached_etag.as_deref())
                );
            if can_refresh_in_place {
                let value =
                    match entry.resolve::<R, P>(&path, Arc::clone(&mutation), content_revision)? {
                        CachedResolution::Projected {
                            value,
                            facts,
                            source,
                        } => CachedResolution::Projected {
                            value,
                            facts,
                            source,
                        },
                        CachedResolution::Document { value, source } => {
                            CachedResolution::Document {
                                value: into_document(value),
                                source,
                            }
                        }
                    };
                Some(Stale304Outcome::InPlace {
                    value,
                    cached_etag,
                    cached_fresh_for,
                    content_id,
                })
            } else {
                let document = super::cache::decode_metadata_cache_payload::<T>(&mut entry.reader)?;
                Some(Stale304Outcome::Rewrite {
                    document,
                    cached_etag,
                    directive,
                })
            }
        })
        .await
        .ok()
        .flatten()?;

        match outcome {
            Stale304Outcome::InPlace {
                value,
                cached_etag,
                cached_fresh_for,
                content_id,
            } => {
                let valid = match &value {
                    CachedResolution::Document { value, .. } => document_is_valid(value),
                    CachedResolution::Projected { facts, .. } => projection_is_valid(facts),
                };
                if !valid {
                    self.invalidate_metadata_cache_key(cache_key);
                    return None;
                }
                let remaining_freshness = self.refresh_metadata_cache_freshness_async(
                    cache_key,
                    cached_fresh_for,
                    super::cache::CacheRefresh::RegistryValidated {
                        stale_reuse: response_directive.stale_reuse(),
                        content_id,
                    },
                );
                Some(MetadataCacheEntry {
                    value,
                    etag: cached_etag.or(response_etag),
                    remaining_freshness,
                })
            }
            Stale304Outcome::Rewrite {
                document,
                cached_etag,
                directive,
            } => {
                if !document_is_valid(&document) {
                    self.invalidate_metadata_cache_key(cache_key);
                    return None;
                }
                let effective_etag = response_etag.as_deref().or(cached_etag.as_deref());
                let (document, written) = self
                    .write_metadata_cache_entry_async(
                        cache_key,
                        document,
                        effective_etag,
                        directive,
                        None,
                    )
                    .await
                    .ok()?;
                Some(MetadataCacheEntry {
                    value: CachedResolution::Document {
                        value: document,
                        source: written.as_ref().and_then(|write| write.source.clone()),
                    },
                    etag: response_etag.or(cached_etag),
                    remaining_freshness: written.map(|write| write.fresh_for).unwrap_or_default(),
                })
            }
        }
    }

    async fn cached_metadata_after_304<F>(
        &self,
        cache_key: &str,
        response: &reqwest::Response,
        validator: Option<&CacheValidator>,
        is_valid: F,
    ) -> Option<MetadataCacheEntry<PackageMetadata>>
    where
        F: FnOnce(&PackageMetadata) -> bool,
    {
        self.cached_metadata_after_304_as(cache_key, response, validator, is_valid)
            .await
    }

    /// Fetch metadata for multiple packages in a single HTTP request.
    ///
    /// Calls: POST /api/registry/batch-metadata
    /// Returns a map of package_name → PackageMetadata.
    ///
    /// This is the key optimization for cold installs — instead of 70+
    /// individual HTTP requests, we batch everything into 1-3 requests.
    pub fn batch_metadata<'fut>(
        &'fut self,
        package_names: &'fut [String],
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<std::collections::HashMap<String, PackageMetadata>, LpmError>,
    > {
        Box::pin(async move {
            let mut metadata = std::collections::HashMap::with_capacity(package_names.len());
            let mut missing = Vec::with_capacity(package_names.len());
            let mut seen = std::collections::HashSet::with_capacity(package_names.len());
            for name in package_names {
                if !seen.insert(name.as_str()) {
                    continue;
                }
                match self.npm_metadata_memory_cache(name, &crate::UpstreamRoute::LpmWorker) {
                    Some(cached) if batch_metadata_entry_matches_name(name, &cached) => {
                        metadata.insert(name.clone(), cached.as_ref().clone());
                    }
                    _ => missing.push(name.clone()),
                }
            }
            if !missing.is_empty() {
                let sent_bearer = self.current_bearer(AuthPosture::PackageRead)?.is_some();
                metadata.extend(
                    self.batch_metadata_inner(&missing, false, &[], false, &[], None)
                        .await?,
                );
                // LPM.dev leaves out of a batch the packages it won't show this
                // caller. A job that asked with no credential may exchange its
                // OIDC identity for one then, or take the one another task got
                // meanwhile, and ask once more; a caller that sent one, which the
                // batch's own recovery has already refreshed if it could, keeps
                // what it got.
                let omitted: Vec<String> = missing
                    .into_iter()
                    .filter(|name| name.starts_with("@lpm.dev/") && !metadata.contains_key(name))
                    .collect();
                if !omitted.is_empty()
                    && !sent_bearer
                    && self
                        .obtain_ci_read_token(None, super::transport::PackageRefusal::Package)
                        .await
                        == super::transport::ReadRecovery::Retry
                {
                    // A second batch that fails leaves the first one's answers.
                    match self
                        .batch_metadata_inner(&omitted, false, &[], false, &[], None)
                        .await
                    {
                        Ok(more) => metadata.extend(more),
                        Err(error) => {
                            tracing::debug!(
                                "batch metadata retry after an exchange failed: {error}"
                            );
                        }
                    }
                }
            }
            Ok(metadata)
        })
    }

    /// Batch fetch with deep transitive resolution.
    /// The server recursively discovers and fetches transitive deps (up to 3 levels),
    /// returning ALL metadata in a single response. This turns 3 sequential batch
    /// calls into 1 round-trip.
    pub fn batch_metadata_deep<'fut>(
        &'fut self,
        package_names: &'fut [String],
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<std::collections::HashMap<String, PackageMetadata>, LpmError>,
    > {
        Box::pin(async move {
            self.batch_metadata_inner(package_names, true, &[], false, &[], None)
                .await
        })
    }

    pub fn batch_metadata_deep_with_release_age_packages<'fut>(
        &'fut self,
        package_names: &'fut [String],
        release_age_package_names: &'fut [String],
        release_age_all_packages: bool,
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<std::collections::HashMap<String, PackageMetadata>, LpmError>,
    > {
        Box::pin(async move {
            self.batch_metadata_inner(
                package_names,
                true,
                release_age_package_names,
                release_age_all_packages,
                &[],
                None,
            )
            .await
        })
    }

    pub fn batch_metadata_deep_with_release_age_packages_and_package_specs<'fut>(
        &'fut self,
        package_names: &'fut [String],
        release_age_package_names: &'fut [String],
        release_age_all_packages: bool,
        package_specs: &'fut [(String, String)],
        release_age_cutoff_unix: Option<i64>,
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<std::collections::HashMap<String, PackageMetadata>, LpmError>,
    > {
        Box::pin(async move {
            self.batch_metadata_inner(
                package_names,
                true,
                release_age_package_names,
                release_age_all_packages,
                package_specs,
                release_age_cutoff_unix,
            )
            .await
        })
    }

    pub fn batch_metadata_deep_with_release_age_packages_and_package_specs_stream<'client, 'fut>(
        &'client self,
        package_names: &'fut [String],
        release_age_package_names: &'fut [String],
        release_age_all_packages: bool,
        package_specs: &'fut [(String, String)],
        release_age_cutoff_unix: Option<i64>,
    ) -> lpm_common::BoxFuture<'fut, Result<BatchMetadataEntryStream<'client>, LpmError>>
    where
        'client: 'fut,
    {
        Box::pin(async move {
            self.batch_metadata_entry_stream_inner(
                package_names,
                true,
                release_age_package_names,
                release_age_all_packages,
                package_specs,
                release_age_cutoff_unix,
            )
            .await
        })
    }

    /// Stream one shallow Worker batch response without retaining all packuments.
    pub fn batch_metadata_stream<'client, 'fut>(
        &'client self,
        package_names: &'fut [String],
    ) -> lpm_common::BoxFuture<'fut, Result<BatchMetadataEntryStream<'client>, LpmError>>
    where
        'client: 'fut,
    {
        Box::pin(async move {
            self.batch_metadata_entry_stream_inner(package_names, false, &[], false, &[], None)
                .await
        })
    }

    async fn batch_metadata_entry_stream_inner(
        &self,
        package_names: &[String],
        deep: bool,
        release_age_package_names: &[String],
        release_age_all_packages: bool,
        package_specs: &[(String, String)],
        release_age_cutoff_unix: Option<i64>,
    ) -> Result<BatchMetadataEntryStream<'_>, LpmError> {
        if package_names.is_empty() {
            return Ok(BatchMetadataEntryStream::json(
                self,
                Vec::new().into_iter(),
                std::time::Instant::now(),
            ));
        }
        self.record_batch_metadata_request_packages(package_names);
        let body = Self::batch_metadata_request_body(
            package_names,
            deep,
            release_age_package_names,
            release_age_all_packages,
            package_specs,
            release_age_cutoff_unix,
        );
        let cache_batch_entries = package_specs.is_empty();
        let allowed_names = (!deep).then(|| package_names.iter().cloned().collect());
        let rpc_start = std::time::Instant::now();
        let (response, cache_principal) = match self.send_batch_metadata_response(&body).await {
            Ok(result) => result,
            Err(error) => {
                crate::timing::record_rpc(rpc_start.elapsed());
                return Err(error);
            }
        };
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        if content_type.contains("application/x-ndjson") {
            BatchMetadataEntryStream::ndjson(
                self,
                response,
                rpc_start,
                cache_batch_entries,
                cache_principal,
                allowed_names,
            )
        } else {
            let map = match self
                .parse_json_batch_with_cache(
                    response,
                    cache_batch_entries,
                    &cache_principal,
                    allowed_names.as_ref(),
                )
                .await
            {
                Ok(map) => map,
                Err(error) => {
                    crate::timing::record_rpc(rpc_start.elapsed());
                    return Err(error);
                }
            };
            Ok(BatchMetadataEntryStream::json(
                self,
                map.into_iter().collect::<Vec<_>>().into_iter(),
                rpc_start,
            ))
        }
    }

    pub(super) async fn batch_metadata_inner(
        &self,
        package_names: &[String],
        deep: bool,
        release_age_package_names: &[String],
        release_age_all_packages: bool,
        package_specs: &[(String, String)],
        release_age_cutoff_unix: Option<i64>,
    ) -> Result<std::collections::HashMap<String, PackageMetadata>, LpmError> {
        if package_names.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        self.record_batch_metadata_request_packages(package_names);
        let body = Self::batch_metadata_request_body(
            package_names,
            deep,
            release_age_package_names,
            release_age_all_packages,
            package_specs,
            release_age_cutoff_unix,
        );

        let rpc_start = std::time::Instant::now();
        let allowed_names = (!deep).then(|| package_names.iter().cloned().collect());
        let result = async {
            let (response, cache_principal) = self.send_batch_metadata_response(&body).await?;
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            if content_type.contains("application/x-ndjson") {
                self.parse_ndjson_batch_with_cache(
                    response,
                    package_specs.is_empty(),
                    cache_principal,
                    allowed_names,
                )
                .await
            } else {
                self.parse_json_batch_with_cache(
                    response,
                    package_specs.is_empty(),
                    &cache_principal,
                    allowed_names.as_ref(),
                )
                .await
            }
        }
        .await;

        crate::timing::record_rpc(rpc_start.elapsed());
        result
    }

    fn record_batch_metadata_request_packages(&self, package_names: &[String]) {
        for package_name in package_names {
            crate::timing::record_metadata_request(package_name);
            crate::timing::record_metadata_cache_miss();
        }
    }

    fn batch_metadata_request_body(
        package_names: &[String],
        deep: bool,
        release_age_package_names: &[String],
        release_age_all_packages: bool,
        package_specs: &[(String, String)],
        release_age_cutoff_unix: Option<i64>,
    ) -> serde_json::Value {
        let mut body = serde_json::json!({ "packages": package_names, "deep": deep });
        if release_age_all_packages {
            if let Some(object) = body.as_object_mut() {
                object.insert(
                    "releaseAgeAllPackages".to_string(),
                    serde_json::Value::Bool(true),
                );
            }
        } else if !release_age_package_names.is_empty()
            && let Some(object) = body.as_object_mut()
        {
            object.insert(
                "releaseAgePackages".to_string(),
                serde_json::json!(release_age_package_names),
            );
        }
        if deep
            && !package_specs.is_empty()
            && let Some(object) = body.as_object_mut()
        {
            object.insert("rangeAware".to_string(), serde_json::Value::Bool(true));
            if let Some(cutoff_unix) = release_age_cutoff_unix {
                object.insert(
                    "releaseAgeCutoffUnix".to_string(),
                    serde_json::json!(cutoff_unix),
                );
            }
            object.insert(
                "packageSpecs".to_string(),
                serde_json::Value::Array(
                    package_specs
                        .iter()
                        .map(|(name, range)| {
                            serde_json::json!({
                                "name": name,
                                "range": range,
                            })
                        })
                        .collect(),
                ),
            );
        }
        body
    }

    async fn send_batch_metadata_response(
        &self,
        body: &serde_json::Value,
    ) -> Result<(reqwest::Response, String), LpmError> {
        let url = format!("{}/api/registry/batch-metadata", self.base_url);
        self.execute_with_recovery(AuthPosture::PackageRead, || async {
            let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
            let cache_principal = bearer_principal_fingerprint(
                bearer.as_deref(),
                self.http.identity_fp_for_url(&self.base_url),
            );
            let mut req = self
                .build_worker_metadata_post(&url)
                .await?
                .header("Accept", "application/x-ndjson")
                .json(&body);
            if let Some(bearer) = bearer {
                req = req.bearer_auth(bearer);
            }
            let req = self
                .apply_worker_metadata_http_version(req, &url)
                .build()
                .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;
            let response = self.send_built_package_metadata_request(req, None).await?;
            Ok((response, cache_principal))
        })
        .await
    }

    /// Parse an NDJSON batch response. Each line is:
    /// `{"name":"lodash","metadata":{...}}\n`. Returns the
    /// fully-populated map.
    async fn parse_ndjson_batch_with_cache(
        &self,
        response: reqwest::Response,
        cache_entries: bool,
        cache_principal: String,
        allowed_names: Option<std::collections::HashSet<String>>,
    ) -> Result<std::collections::HashMap<String, PackageMetadata>, LpmError> {
        let mut map = std::collections::HashMap::new();
        let mut entries =
            NdjsonBatchEntryStream::new(response, cache_entries, cache_principal, allowed_names)?;
        while let Some((name, meta)) = entries.next(self).await? {
            match map.entry(name) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    merge_batch_package_metadata(entry.get_mut(), meta);
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(meta);
                }
            }
        }
        Ok(map)
    }

    /// Parse a legacy JSON batch response: `{ "packages": { "name": {...} } }`
    async fn parse_json_batch_with_cache(
        &self,
        response: reqwest::Response,
        cache_entries: bool,
        cache_principal: &str,
        allowed_names: Option<&std::collections::HashSet<String>>,
    ) -> Result<std::collections::HashMap<String, PackageMetadata>, LpmError> {
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let response: JsonBatchResponse = parse_capped_metadata(response, "batch metadata").await?;
        let packages = response
            .packages
            .ok_or_else(|| LpmError::Registry("batch response missing packages".into()))?
            .0;

        let package_count = packages.len();
        let mut map = std::collections::HashMap::with_capacity(packages.len());
        for (name, meta) in packages {
            if allowed_names.is_some_and(|allowed| !allowed.contains(&name)) {
                tracing::debug!("skipping unrequested JSON metadata entry: {name}");
                continue;
            }
            if !batch_metadata_entry_matches_name(&name, &meta) {
                continue;
            }

            if cache_entries {
                let cache_key = self.batch_metadata_cache_key_for_principal(&name, cache_principal);
                self.write_metadata_cache_with_directive(&cache_key, &meta, None, cache_directive);
            }
            let meta = self
                .npm_metadata_memory_cache(&name, &crate::UpstreamRoute::LpmWorker)
                .map_or(meta, |snapshot| snapshot.as_ref().clone());
            map.insert(name, meta);
        }

        tracing::debug!(
            "batch metadata (JSON): requested {}, received {}",
            package_count,
            map.len()
        );
        Ok(map)
    }

    // ─── Package Endpoints ──────────────────────────────────────────

    /// Fetch full metadata for an LPM package.
    ///
    /// Calls: GET /api/registry/@lpm.dev/owner.package-name
    ///
    /// Uses a two-tier caching strategy:
    /// 1. **TTL hit** — If cache is fresh (< 5 min), return immediately without HTTP.
    /// 2. **Conditional request** — If cache is stale but has an ETag, send
    ///    `If-None-Match`. A 304 response revalidates the cache without transferring data.
    /// 3. **Full fetch** — Otherwise fetch fresh data and cache it with the server's ETag.
    pub fn get_package_metadata<'fut>(
        &'fut self,
        name: &'fut PackageName,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_package_metadata_inner(name, MetadataCachePolicy::UseFresh)
                .await
                .map(|result| result.metadata)
        })
    }

    /// Fetch full metadata for an LPM package without reading or validating
    /// the existing packument cache.
    pub fn refetch_package_metadata<'fut>(
        &'fut self,
        name: &'fut PackageName,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_package_metadata_inner(name, MetadataCachePolicy::Reload)
                .await
                .map(|result| result.metadata)
        })
    }

    /// Recover a stored publisher session after a required version was absent,
    /// then reload metadata under the current bearer cache partition.
    pub fn refetch_package_metadata_after_missing_version<'fut>(
        &'fut self,
        name: &'fut PackageName,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            let bearer = self.current_bearer(AuthPosture::PackageRead)?;
            self.recover_package_read_session(
                bearer.as_deref(),
                super::transport::PackageRefusal::Package,
            )
            .await?;
            self.refetch_package_metadata(name).await
        })
    }

    /// Revalidate LPM package metadata even when the cached packument is
    /// within its normal install TTL. Reuses the cached body on HTTP 304.
    pub fn revalidate_package_metadata_with_timings<'fut>(
        &'fut self,
        name: &'fut PackageName,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_package_metadata_inner(name, MetadataCachePolicy::Revalidate)
                .await
        })
    }

    async fn get_package_metadata_inner(
        &self,
        name: &PackageName,
        cache_policy: MetadataCachePolicy,
    ) -> Result<TimedPackageMetadata, LpmError> {
        let scoped = name.scoped();
        crate::timing::record_metadata_request(&scoped);
        let cache_key = self.lpm_metadata_cache_key(&scoped)?;
        let mut timings = PackageMetadataFetchTimings::default();

        let flight_token = (cache_policy == MetadataCachePolicy::UseFresh)
            .then(|| metadata_fetch_flight_token(&cache_key));

        let cache_read_start = std::time::Instant::now();
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
            && batch_metadata_entry_matches_name(&scoped, &cached)
        {
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit: {scoped}");
            return Ok(TimedPackageMetadata {
                metadata: cached,
                timings,
            });
        }
        timings.cache_read_ms = cache_read_start.elapsed().as_millis();
        crate::timing::record_metadata_cache_miss();

        let _flight = if let Some(token) = flight_token {
            let flight = token.lock().await;
            if flight.should_recheck_disk()
                && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
                && batch_metadata_entry_matches_name(&scoped, &cached)
            {
                timings.cache_hit = true;
                tracing::debug!("metadata cache hit (coalesced): {scoped}");
                return Ok(TimedPackageMetadata {
                    metadata: cached,
                    timings,
                });
            }
            Some(flight)
        } else {
            None
        };

        // npm registries expect raw scoped names in the path:
        // /api/registry/@lpm.dev/owner.package (NOT percent-encoded)
        let url = format!("{}/api/registry/{scoped}", self.base_url);

        // Time the network portion only. TTL cache hits above return
        // before this point, so the RPC counter never double-counts them.
        let rpc_start = std::time::Instant::now();

        // Posture: AuthRequired. `@lpm.dev` package metadata may be
        // gated; on 401 the recovery wrapper performs one silent
        // refresh + retry. The closure re-reads ETag + bearer each
        // attempt so the rotated token is used on retry.
        let url_ref = url.as_str();
        let scoped_ref = scoped.as_str();
        let parse_context = format!(
            "get_package_metadata {scoped} @ {}",
            super::config::safe_url_for_diagnostic(&self.base_url)
        );
        let parse_context = parse_context.as_str();
        let initial_timings = timings;
        let result = self
            .execute_with_package_access_recovery(|| {
                let mut timings = initial_timings;
                async move {
                    let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
                    let attempt_cache_key = self.metadata_cache_key_for_origin(
                        "lpm",
                        &self.base_url,
                        scoped_ref,
                        bearer.as_deref(),
                    );
                    let validator_start = std::time::Instant::now();
                    let cache_validator = if cache_policy != MetadataCachePolicy::Reload {
                        self.read_cache_validator_async(&attempt_cache_key).await
                    } else {
                        None
                    };
                    timings.validator_read_ms = validator_start.elapsed().as_millis();
                    timings.cache_age_seconds = cache_validator
                        .as_ref()
                        .and_then(|validator| validator.age_seconds);
                    let mut req = self
                        .build_worker_metadata_get_with_bearer(url_ref, bearer.as_deref())
                        .await?;
                    if let Some(etag) = cache_validator.as_ref().and_then(|c| c.etag.as_deref()) {
                        req = req.header("If-None-Match", etag);
                    }

                    let http_start = std::time::Instant::now();
                    let mut response = self.send_package_metadata_request(req).await?;
                    timings.http_ms = http_start.elapsed().as_millis();

                    if cache_policy != MetadataCachePolicy::Reload
                        && response.status() == reqwest::StatusCode::NOT_MODIFIED
                    {
                        timings.not_modified = true;
                        let cache_304_start = std::time::Instant::now();
                        if let Some(cached) = self
                            .cached_metadata_after_304(
                                &attempt_cache_key,
                                &response,
                                cache_validator.as_ref(),
                                |metadata| batch_metadata_entry_matches_name(scoped_ref, metadata),
                            )
                            .await
                        {
                            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                            tracing::debug!("metadata cache revalidated (304): {}", name.scoped());
                            return Ok(TimedPackageMetadata {
                                metadata: cached.value,
                                timings,
                            });
                        }
                        timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                        timings.not_modified = false;
                        let retry_http_start = std::time::Instant::now();
                        response = self
                            .send_package_metadata_request(
                                self.build_worker_metadata_get_with_bearer(
                                    url_ref,
                                    bearer.as_deref(),
                                )
                                .await?,
                            )
                            .await?;
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(retry_http_start.elapsed().as_millis());
                    }

                    let etag = Self::response_etag(&response);
                    let cache_directive = Self::metadata_cache_directive(response.headers());

                    let (metadata, body_timings) = parse_capped_metadata_with_timing::<
                        PackageMetadata,
                    >(response, parse_context)
                    .await?;
                    let metadata = Self::validate_package_metadata_identity(
                        scoped_ref,
                        metadata,
                        "LPM registry",
                    )?;
                    timings.body_read_ms = body_timings.body_read_ms;
                    timings.json_decode_ms = body_timings.json_parse_ms;
                    timings.body_bytes = body_timings.body_bytes;

                    let cache_write_start = std::time::Instant::now();
                    self.write_metadata_cache_with_directive(
                        &attempt_cache_key,
                        &metadata,
                        etag.as_deref(),
                        cache_directive,
                    );
                    timings.cache_write_dispatch_ms = cache_write_start.elapsed().as_millis();
                    Ok(TimedPackageMetadata { metadata, timings })
                }
            })
            .await;

        crate::timing::record_rpc(rpc_start.elapsed());
        result
    }

    /// Fetch metadata for an npm package from the upstream npm registry.
    ///
    /// First tries via LPM's upstream proxy (if enabled), then falls back
    /// to the public npm registry at registry.npmjs.org when the proxy misses.
    ///
    /// Supports ETag conditional requests for both proxy and direct npm paths.
    pub fn get_npm_package_metadata<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move { self.get_npm_package_metadata_inner(name, true).await })
    }

    /// Revalidate npm metadata through the Worker route with direct-npm
    /// fallback, bypassing local cache freshness while preserving conditional
    /// validators.
    pub fn revalidate_npm_package_metadata<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move { self.get_npm_package_metadata_inner(name, false).await })
    }

    async fn get_npm_package_metadata_inner(
        &self,
        name: &str,
        use_cache: bool,
    ) -> Result<PackageMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_worker_metadata_cache_key(name)?;

        // Tier 1: TTL-based cache hit
        if use_cache
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit: npm:{name}");
            return Ok(cached);
        }
        crate::timing::record_metadata_cache_miss();

        let _flight = metadata_fetch_flight_guard(&cache_key).await;
        if use_cache
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            tracing::debug!("metadata cache hit (coalesced): npm:{name}");
            return Ok(cached);
        }

        // Past this point the call WILL hit a registry (proxy or upstream).
        // `record_rpc` fires in each tier's exit path (success or error)
        // so the counter captures real network time, not cache fast-paths.
        let rpc_start = std::time::Instant::now();
        // Macro closing over `rpc_start` so every exit path bumps the
        // counter exactly once before returning. Mirrors the existing
        // `execute_with_recovery` wrap on `get_package_metadata`.
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        // Tier 2: Try LPM upstream proxy with conditional request
        let proxy_url = format!("{}/api/registry/{}", self.base_url, name);

        match self
            .send_worker_metadata_get_scoped(&proxy_url, None, "npm-worker", name, true)
            .await
        {
            Ok((mut response, mut response_cache_key, response_cache_validator)) => {
                if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                    if let Some(cached) = self
                        .cached_metadata_after_304(
                            &response_cache_key,
                            &response,
                            response_cache_validator.as_ref(),
                            |metadata| batch_metadata_entry_matches_name(name, metadata),
                        )
                        .await
                    {
                        tracing::debug!("metadata cache revalidated (304): npm:{name}");
                        return finish!(Ok(cached.value));
                    }
                    (response, response_cache_key, _) = self
                        .send_worker_metadata_get_scoped(
                            &proxy_url,
                            None,
                            "npm-worker",
                            name,
                            false,
                        )
                        .await?;
                }

                if response.status().is_success() {
                    let etag = Self::response_etag(&response);
                    let cache_directive = Self::metadata_cache_directive(response.headers());

                    if let Ok(metadata) = parse_capped_metadata::<PackageMetadata>(
                        response,
                        &format!("get_npm_package_metadata (proxy) {name}"),
                    )
                    .await
                    {
                        let metadata = match Self::validate_package_metadata_identity(
                            name,
                            metadata,
                            "LPM npm proxy",
                        ) {
                            Ok(metadata) => metadata,
                            Err(error) => return finish!(Err(error)),
                        };
                        tracing::debug!("fetched {name} via LPM upstream proxy");
                        self.write_metadata_cache_with_directive(
                            &response_cache_key,
                            &metadata,
                            etag.as_deref(),
                            cache_directive,
                        );
                        return finish!(Ok(metadata));
                    }
                }
            }
            Err(error) if error.is_not_found() => {
                tracing::debug!("npm metadata miss via LPM upstream proxy: {name}");
            }
            Err(error) if Self::npm_proxy_can_fallback_to_direct(&error) => {
                // Proxy access can be unavailable for standalone npm packages.
                // Direct npm remains the compatibility fallback; firewall
                // block errors use a distinct variant and are not swallowed here.
                tracing::debug!(
                    "npm proxy unavailable for {name}: {error}; falling back to public registry"
                );
            }
            Err(error) => return finish!(Err(error)),
        }

        // Tier 3: Fall back to public npm registry (no auth needed)
        // Use abbreviated packument to reduce payload by 50-90%
        let direct_cache_key = self.npm_direct_metadata_cache_key(name, PublicNpmAccess::ANONYMOUS);
        if use_cache
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&direct_cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return finish!(Ok(cached));
        }
        let direct_cache_validator = self.read_cache_validator_async(&direct_cache_key).await;
        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        tracing::debug!("fetching {name} from npm registry");
        let req = self
            .http
            .for_url_inner(&npm_url)
            .await?
            .get(&npm_url)
            .header("Accept", "application/vnd.npm.install-v1+json");
        let req = Self::apply_cached_etag(req, direct_cache_validator.as_ref());
        let mut response = match self.send_package_metadata_request(req).await {
            Ok(r) => r,
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &direct_cache_key,
                    &response,
                    direct_cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!("metadata cache revalidated (direct fallback 304): npm:{name}");
                return finish!(Ok(cached.value));
            }
            response = match self
                .send_package_metadata_request(
                    self.http
                        .for_url_inner(&npm_url)
                        .await?
                        .get(&npm_url)
                        .header("Accept", "application/vnd.npm.install-v1+json"),
                )
                .await
            {
                Ok(r) => r,
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata_res = parse_capped_metadata::<PackageMetadata>(
            response,
            &format!("get_npm_package_metadata (direct) {name}"),
        )
        .await;
        let metadata = match metadata_res {
            Ok(m) => m,
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "direct npm fallback") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        self.write_metadata_cache_with_directive(
            &direct_cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok(metadata))
    }

    /// Fetch npm package metadata direct from `registry.npmjs.org`,
    /// skipping the LPM Worker proxy tier entirely.
    ///
    /// Used when running in [`RouteMode::Direct`](crate::RouteMode::Direct):
    /// bypassing the Worker is the whole point, so we must NOT fall back
    /// to it on a miss. The TTL cache is preserved so warm installs and
    /// previously-seen packages stay cache-fast.
    pub fn get_npm_metadata_direct<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_with_timings(name)
                .await
                .map(|result| result.metadata)
        })
    }

    pub fn get_npm_metadata_direct_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_inner(
                name,
                MetadataCachePolicy::UseFresh,
                PublicNpmAccess::ANONYMOUS,
            )
            .await
        })
    }

    /// Revalidate direct npm metadata regardless of the normal install TTL.
    pub fn revalidate_npm_metadata_direct_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_inner(
                name,
                MetadataCachePolicy::Revalidate,
                PublicNpmAccess::ANONYMOUS,
            )
            .await
        })
    }

    /// Revalidate full direct npm metadata (`Accept: application/json`) so
    /// display commands like `lpm info` receive `description`, `time`,
    /// `devDependencies`, `license`, `homepage`, and `bin`.
    pub fn revalidate_npm_metadata_direct_full_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<FullPackageMetadataOutcome, LpmError>> {
        Box::pin(async move {
            self.revalidate_npm_metadata_direct_full_inner(name, PublicNpmAccess::ANONYMOUS)
                .await
        })
    }

    async fn revalidate_npm_metadata_direct_full_inner(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> Result<FullPackageMetadataOutcome, LpmError> {
        self.with_npm_install_auth_fallback(
            name,
            access,
            |effective_access| async move {
                self.revalidate_npm_metadata_direct_full_once(name, effective_access)
                    .await
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn revalidate_npm_metadata_direct_full_once(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> Result<FullPackageMetadataOutcome, LpmError> {
        crate::timing::record_metadata_request(name);
        // Separate namespace from earlier full-metadata cache entries so stale
        // cached documents lacking display fields are never served on 304.
        let cache_key = self.npm_access_cache_key("npm-direct-full-display", name, access);
        let mut timings = PackageMetadataFetchTimings::default();
        let flight_token = metadata_fetch_flight_token(&cache_key);
        let _flight = flight_token.lock().await;

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);

        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        tracing::debug!("fetching full metadata for {name} direct from npm registry");
        let req = self
            .npm_registry_get(&npm_url, "application/json", access)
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
            Err(e) => {
                return finish!(Err(Self::identify_empty_metadata_not_found(name, e)));
            }
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                return finish!(Ok(FullPackageMetadataOutcome::Full(Box::new(
                    TimedPackageMetadata {
                        metadata: cached.value,
                        timings,
                    }
                ))));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            timings.not_modified = false;
            let req = self
                .npm_registry_get(&npm_url, "application/json", access)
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
                Err(e) => {
                    return finish!(Err(Self::identify_empty_metadata_not_found(name, e)));
                }
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (parsed, body_timings) = super::body::parse_capped_metadata_attempt(
            response,
            MAX_METADATA_BYTES,
            &format!("revalidate_npm_metadata_direct_full {name}"),
            |buf| serde_json::from_slice::<PackageMetadata>(buf),
        )
        .await;
        if body_timings.cap_exceeded {
            return finish!(Ok(FullPackageMetadataOutcome::ExceededSizeCap));
        }
        let metadata = match parsed {
            Ok(parsed) => parsed,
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
        let (metadata, _written) = match self
            .write_metadata_cache_entry_async(
                &cache_key,
                metadata,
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
        finish!(Ok(FullPackageMetadataOutcome::Full(Box::new(
            TimedPackageMetadata { metadata, timings }
        ))))
    }

    async fn get_npm_metadata_direct_inner(
        &self,
        name: &str,
        cache_policy: MetadataCachePolicy,
        access: PublicNpmAccess<'_>,
    ) -> Result<TimedPackageMetadata, LpmError> {
        self.with_npm_install_auth_fallback(
            name,
            access,
            |effective_access| {
                Box::pin(async move {
                    self.get_npm_metadata_direct_once(name, cache_policy, effective_access)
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

    async fn get_npm_metadata_direct_once(
        &self,
        name: &str,
        cache_policy: MetadataCachePolicy,
        access: PublicNpmAccess<'_>,
    ) -> Result<TimedPackageMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_direct_metadata_cache_key(name, access);
        let memory_cache_key = self.direct_metadata_memory_cache_key(&cache_key);
        let mut timings = PackageMetadataFetchTimings::default();

        let flight_token = metadata_fetch_flight_token(&cache_key);

        let memory_read_start = std::time::Instant::now();
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            timings.cache_read_ms = memory_read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            return Ok(TimedPackageMetadata {
                metadata: cached,
                timings,
            });
        }

        let cache_read_start = std::time::Instant::now();
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
            && batch_metadata_entry_matches_name(name, &cached.value)
        {
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
            timings.cache_hit = true;
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit (direct): npm:{name}");
            self.remember_metadata_for_command(
                &memory_cache_key,
                &cached.value,
                cached.remaining_freshness,
            );
            return Ok(TimedPackageMetadata {
                metadata: cached.value,
                timings,
            });
        }
        timings.cache_read_ms = cache_read_start.elapsed().as_millis();
        crate::timing::record_metadata_cache_miss();

        let flight = flight_token.lock().await;
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            timings.cache_hit = true;
            tracing::debug!("metadata memory cache hit (direct, coalesced): npm:{name}");
            return Ok(TimedPackageMetadata {
                metadata: cached,
                timings,
            });
        }
        if flight.should_recheck_disk() {
            let coalesced_read_start = std::time::Instant::now();
            if cache_policy == MetadataCachePolicy::UseFresh
                && let Some(cached) = self
                    .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                    .await
                && batch_metadata_entry_matches_name(name, &cached.value)
            {
                timings.cache_read_ms = timings
                    .cache_read_ms
                    .saturating_add(coalesced_read_start.elapsed().as_millis());
                timings.cache_hit = true;
                tracing::debug!("metadata cache hit (direct, coalesced): npm:{name}");
                self.remember_metadata_for_command(
                    &memory_cache_key,
                    &cached.value,
                    cached.remaining_freshness,
                );
                return Ok(TimedPackageMetadata {
                    metadata: cached.value,
                    timings,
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

        if cache_policy != MetadataCachePolicy::UseFresh {
            self.selective_raw_bodies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .evict(&cache_key);
        } else if let Some(promoted) = match self
            .materialize_selective_raw_body_if_present::<super::projection::NoProjection>(
                name,
                &cache_key,
                &memory_cache_key,
            )
            .await
        {
            Ok(result) => result,
            Err(error) => return finish!(Err(error)),
        } && let super::projection::ResolutionMetadata::Document { metadata, .. } =
            promoted.metadata
        {
            timings.add_attempt(&promoted.timings);
            return finish!(Ok(TimedPackageMetadata {
                metadata: std::sync::Arc::unwrap_or_clone(metadata),
                timings,
            }));
        }

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);

        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        tracing::debug!("fetching {name} direct from npm registry");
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
            Err(e) => {
                return finish!(Err(Self::identify_empty_metadata_not_found(name, e)));
            }
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                tracing::debug!("metadata cache revalidated (direct 304): npm:{name}");
                self.remember_metadata_for_command(
                    &memory_cache_key,
                    &cached.value,
                    cached.remaining_freshness,
                );
                return finish!(Ok(TimedPackageMetadata {
                    metadata: cached.value,
                    timings,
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
                Err(e) => {
                    return finish!(Err(Self::identify_empty_metadata_not_found(name, e)));
                }
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (metadata, body_timings) = match parse_capped_metadata_with_timing::<
            preferred::resolver_cache::ResolverMetadata,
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
        let (metadata, _written) = match self
            .write_metadata_cache_entry_async(
                &cache_key,
                metadata,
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
        self.remember_metadata_for_command(
            &memory_cache_key,
            &metadata,
            cache_directive.local_freshness().unwrap_or_default(),
        );
        finish!(Ok(TimedPackageMetadata { metadata, timings }))
    }

    pub fn get_npm_version_metadata_direct_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_version_metadata_direct_attempt(name, version, PublicNpmAccess::ANONYMOUS)
                .await
                .map_err(|failure| failure.error)
        })
    }

    /// Fetch an exact manifest while retaining measured work when it fails.
    pub fn get_npm_version_metadata_direct_attempt<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        access: PublicNpmAccess<'fut>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, Box<PackageMetadataFetchError>>>
    {
        Box::pin(async move {
            let (result, timings) = self
                .get_npm_selected_version_with_timings(name, version, false, access)
                .await;
            result.map_err(|error| Box::new(PackageMetadataFetchError { error, timings }))
        })
    }

    /// Fetch an exact manifest and return a [`ProjectionSlot`] bound strictly
    /// to a newly scheduled or completed disk cache write for that exact
    /// version document. In-memory, coalesced, 304, and warm disk hits return
    /// `None` so callers never publish a projection against an unrelated
    /// on-disk content ID.
    #[allow(clippy::type_complexity)]
    pub fn get_npm_version_metadata_direct_with_projection_attempt<'fut, P: MetadataProjection>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        access: PublicNpmAccess<'fut>,
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<(TimedPackageMetadata, Option<ProjectionSlot>), Box<PackageMetadataFetchError>>,
    > {
        Box::pin(async move {
            let (result, timings) = self
                .get_npm_selected_version_with_timings_and_source(name, version, false, access)
                .await;
            match result {
                Ok((fetched, source)) => {
                    let facts = ProjectionFacts {
                        versions_complete: false,
                        latest: None,
                        covered_ranges: vec![version.to_owned(), format!("={version}")],
                    };
                    let slot = source.and_then(|source| source.slot::<P>(facts));
                    Ok((fetched, slot))
                }
                Err(error) => Err(Box::new(PackageMetadataFetchError { error, timings })),
            }
        })
    }

    /// Select one authoritative version from a capped, full npm package history.
    /// Falls back to the version endpoint when the history is unavailable or too large.
    pub fn get_npm_version_from_history_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_version_from_history_attempt(name, version, PublicNpmAccess::ANONYMOUS)
                .await
                .map_err(|failure| failure.error)
        })
    }

    /// Whether this package's full history is known to exceed the size cap for
    /// selecting one version from it, in this command or a recent one.
    pub(super) async fn history_known_oversized(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> bool {
        let history_key = self.npm_access_cache_key("npm-direct-raw-full", name, access);
        if self.history_cache.is_oversized(&history_key) {
            return true;
        }
        let Some(path) = self.cache_path(&self.npm_oversized_history_cache_key(name, access))
        else {
            return false;
        };
        let known = tokio::task::spawn_blocking(move || {
            Self::read_stale_metadata_cache_path_as::<OversizedHistory>(&path)
        })
        .await
        .ok()
        .flatten()
        .is_some_and(|(marker, _, _)| marker.applies());
        if known {
            self.history_cache.mark_oversized(&history_key);
        }
        known
    }

    fn remember_oversized_history(&self, name: &str, access: PublicNpmAccess<'_>) {
        self.history_cache
            .mark_oversized(&self.npm_access_cache_key("npm-direct-raw-full", name, access));
        self.write_metadata_cache_with_directive(
            &self.npm_oversized_history_cache_key(name, access),
            &OversizedHistory::observed_now(),
            None,
            MetadataCacheDirective::Unspecified,
        );
    }

    pub(super) fn npm_oversized_history_cache_key(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_access_cache_key("npm-direct-history-oversized", name, access)
    }

    /// Select a full-history manifest with exact fallback and cumulative failure timings.
    pub fn get_npm_version_from_history_attempt<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        access: PublicNpmAccess<'fut>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, Box<PackageMetadataFetchError>>>
    {
        Box::pin(async move {
            let (result, failed_timings) = self
                .get_npm_selected_version_with_timings(name, version, true, access)
                .await;
            match result {
                Ok(metadata) => Ok(metadata),
                // The firewall refuses the version itself, so the exact document
                // would be refused too or answer with something less telling.
                Err(error @ LpmError::NpmFirewallBlocked(_)) => {
                    Err(Box::new(PackageMetadataFetchError {
                        error,
                        timings: failed_timings,
                    }))
                }
                Err(error) => {
                    tracing::debug!(
                        "selected npm history for {name}@{version} unavailable: {error}"
                    );
                    match self
                        .get_npm_version_metadata_direct_attempt(name, version, access)
                        .await
                    {
                        Ok(mut fallback) => {
                            fallback.timings.add_attempt(&failed_timings);
                            Ok(fallback)
                        }
                        Err(mut failure) => {
                            failure.timings.add_attempt(&failed_timings);
                            Err(failure)
                        }
                    }
                }
            }
        })
    }

    pub(super) async fn get_npm_selected_version_with_timings(
        &self,
        name: &str,
        version: &str,
        from_history: bool,
        access: PublicNpmAccess<'_>,
    ) -> (
        Result<TimedPackageMetadata, LpmError>,
        PackageMetadataFetchTimings,
    ) {
        let (result, timings) = self
            .get_npm_selected_version_with_timings_and_source(name, version, from_history, access)
            .await;
        (result.map(|(fetched, _)| fetched), timings)
    }

    async fn get_npm_selected_version_with_timings_and_source(
        &self,
        name: &str,
        version: &str,
        from_history: bool,
        access: PublicNpmAccess<'_>,
    ) -> (
        Result<(TimedPackageMetadata, Option<ProjectionSource>), LpmError>,
        PackageMetadataFetchTimings,
    ) {
        if !access.is_anonymous() {
            return self
                .get_npm_selected_version_with_timings_and_source_once(
                    name,
                    version,
                    from_history,
                    access,
                )
                .await;
        }
        let Some(scope) = self.eligible_npm_fallback_scope_for_package(name) else {
            return self
                .get_npm_selected_version_with_timings_and_source_once(
                    name,
                    version,
                    from_history,
                    access,
                )
                .await;
        };
        let preauth = if let Some(resolved) = self.memoized_npm_fallback_for_scope(&scope) {
            Some(resolved)
        } else if !self.is_npm_fallback_scope_rejected(&scope)
            && self.has_persisted_private_npm_scope_marker(&scope)
        {
            self.resolve_npm_install_fallback().await
        } else {
            None
        };
        if let Some(resolved) = preauth {
            let (auth_result, auth_timings) = self
                .get_npm_selected_version_with_timings_and_source_once(
                    name,
                    version,
                    from_history,
                    PublicNpmAccess::with_auth(Some(&resolved.auth)),
                )
                .await;
            match auth_result {
                Ok(value) => {
                    self.memoize_npm_fallback_scope(&scope);
                    return (Ok(value), auth_timings);
                }
                Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                    if self.is_npm_unauthorized_error(&retry_error) {
                        self.mark_npm_fallback_credential_rejected_401(&scope);
                    }
                    let (anon_result, mut anon_timings) = self
                        .get_npm_selected_version_with_timings_and_source_once(
                            name,
                            version,
                            from_history,
                            PublicNpmAccess::ANONYMOUS,
                        )
                        .await;
                    anon_timings.add_attempt(&auth_timings);
                    return match anon_result {
                        Ok((mut fetched, source)) => {
                            self.mark_npm_fallback_scope_rejected(&scope);
                            fetched.timings.add_attempt(&auth_timings);
                            (Ok((fetched, source)), anon_timings)
                        }
                        Err(anon_error) if self.is_npm_private_auth_error(&anon_error) => (
                            Err(Self::annotate_npm_fallback_rejection(
                                anon_error,
                                retry_error,
                                resolved.source,
                            )),
                            anon_timings,
                        ),
                        Err(anon_error) => (Err(anon_error), anon_timings),
                    };
                }
                Err(error) => {
                    if self.prefer_offline() {
                        let (anon_result, mut anon_timings) = self
                            .get_npm_selected_version_with_timings_and_source_once(
                                name,
                                version,
                                from_history,
                                PublicNpmAccess::ANONYMOUS,
                            )
                            .await;
                        if let Ok((mut fetched, source)) = anon_result {
                            anon_timings.add_attempt(&auth_timings);
                            fetched.timings.add_attempt(&auth_timings);
                            return (Ok((fetched, source)), anon_timings);
                        }
                    }
                    return (Err(error), auth_timings);
                }
            }
        }
        let (first_result, first_timings) = self
            .get_npm_selected_version_with_timings_and_source_once(
                name,
                version,
                from_history,
                PublicNpmAccess::ANONYMOUS,
            )
            .await;
        match first_result {
            Ok(value) => (Ok(value), first_timings),
            Err(error) if self.is_npm_private_auth_error(&error) => {
                let Some(resolved) = self.resolve_npm_install_fallback().await else {
                    return (Err(error), first_timings);
                };
                let (retry_result, mut retry_timings) = self
                    .get_npm_selected_version_with_timings_and_source_once(
                        name,
                        version,
                        from_history,
                        PublicNpmAccess::with_auth(Some(&resolved.auth)),
                    )
                    .await;
                retry_timings.add_attempt(&first_timings);
                match retry_result {
                    Ok((mut fetched, source)) => {
                        self.memoize_npm_fallback_scope(&scope);
                        fetched.timings.add_attempt(&first_timings);
                        (Ok((fetched, source)), retry_timings)
                    }
                    Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                        if self.is_npm_unauthorized_error(&retry_error) {
                            self.mark_npm_fallback_credential_rejected_401(&scope);
                        }
                        (
                            Err(Self::annotate_npm_fallback_rejection(
                                error,
                                retry_error,
                                resolved.source,
                            )),
                            retry_timings,
                        )
                    }
                    Err(retry_error) => (Err(retry_error), retry_timings),
                }
            }
            Err(error) => (Err(error), first_timings),
        }
    }

    async fn get_npm_selected_version_with_timings_and_source_once(
        &self,
        name: &str,
        version: &str,
        from_history: bool,
        access: PublicNpmAccess<'_>,
    ) -> (
        Result<(TimedPackageMetadata, Option<ProjectionSource>), LpmError>,
        PackageMetadataFetchTimings,
    ) {
        crate::timing::record_metadata_request(name);
        let cache_key = if from_history {
            self.npm_selected_history_cache_key(name, version, access)
        } else {
            self.npm_direct_version_metadata_cache_key(name, version, access)
        };
        let memory_cache_key = self.direct_metadata_memory_cache_key(&cache_key);
        let mut timings = PackageMetadataFetchTimings {
            selected_from_history: from_history,
            ..PackageMetadataFetchTimings::default()
        };

        let result = async {
            let cache_read_start = std::time::Instant::now();
            if let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
                && package_metadata_matches_version_doc(name, version, &cached)
            {
                timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                return Ok((
                    TimedPackageMetadata {
                        metadata: cached,
                        timings,
                    },
                    None,
                ));
            }
            if !from_history {
                // The `npm-direct` entry is the abbreviated packument, which
                // stands in for the version document except for `libc`.
                let abbreviated_memory_key = self.direct_metadata_memory_cache_key(
                    &self.npm_direct_metadata_cache_key(name, access),
                );
                if let Some((abbreviated, remaining_ttl)) =
                    self.read_metadata_memory_cache_arc_with_remaining(&abbreviated_memory_key)
                    && let Some(manifest) = abbreviated.versions.get(version)
                    && !manifest.libc_restriction_may_be_missing()
                    && let Ok(mut projected) =
                        package_metadata_from_version_doc(name, version, manifest.clone())
                {
                    if let Some(published_at) = abbreviated.time.get(version) {
                        projected
                            .time
                            .insert(version.to_owned(), published_at.clone());
                    }
                    self.remember_metadata_for_command(
                        &memory_cache_key,
                        &projected,
                        remaining_ttl,
                    );
                    timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                    timings.cache_hit = true;
                    crate::timing::record_metadata_cache_hit();
                    return Ok((
                        TimedPackageMetadata {
                            metadata: projected,
                            timings,
                        },
                        None,
                    ));
                }
            }
            if !self.force_revalidate_metadata
                && let Some(cache_path) = self.cache_path(&cache_key)
            {
                let secondary_path = if from_history {
                    self.cache_path(
                        &self.npm_direct_version_metadata_cache_key(name, version, access),
                    )
                } else {
                    self.cache_path(&self.npm_selected_history_cache_key(name, version, access))
                };
                let abbreviated_packument_path =
                    self.cache_path(&self.npm_direct_metadata_cache_key(name, access));
                let preferred_packument_path =
                    self.cache_path(&self.npm_preferred_metadata_cache_key(name, access));
                let target_name = name.to_owned();
                let target_version = version.to_owned();
                let cached_hit = tokio::task::spawn_blocking(move || {
                    let mut stale_version_hit: Option<(
                        PackageMetadata,
                        bool,
                        std::time::Duration,
                    )> = None;
                    if let Some(mut entry) = super::cache::open_metadata_cache_entry(&cache_path) {
                        let remaining = entry.remaining_freshness();
                        let is_fresh = remaining.is_some();
                        if let Some(doc) = super::cache::decode_metadata_cache_payload::<
                            PackageMetadata,
                        >(&mut entry.reader)
                        {
                            if is_fresh {
                                if batch_metadata_entry_matches_name(&target_name, &doc)
                                    && package_metadata_matches_version_doc(
                                        &target_name,
                                        &target_version,
                                        &doc,
                                    )
                                {
                                    return Some((
                                        doc,
                                        from_history,
                                        remaining.unwrap_or(super::cache::METADATA_CACHE_TTL),
                                    ));
                                }
                            } else if batch_metadata_entry_matches_name(&target_name, &doc)
                                && version_doc_has_immutable_dist(
                                    &target_name,
                                    &target_version,
                                    &doc,
                                )
                            {
                                stale_version_hit =
                                    Some((doc, from_history, super::cache::METADATA_CACHE_TTL));
                            }
                        }
                    }
                    if let Some(secondary_path) = secondary_path
                        && let Some(mut entry) =
                            super::cache::open_metadata_cache_entry(&secondary_path)
                    {
                        let remaining = entry.remaining_freshness();
                        let is_fresh = remaining.is_some();
                        if (is_fresh || stale_version_hit.is_none())
                            && let Some(doc) = super::cache::decode_metadata_cache_payload::<
                                PackageMetadata,
                            >(&mut entry.reader)
                        {
                            if is_fresh
                                && batch_metadata_entry_matches_name(&target_name, &doc)
                                && package_metadata_matches_version_doc(
                                    &target_name,
                                    &target_version,
                                    &doc,
                                )
                            {
                                return Some((
                                    doc,
                                    !from_history,
                                    remaining.unwrap_or(super::cache::METADATA_CACHE_TTL),
                                ));
                            }
                            if !is_fresh
                                && stale_version_hit.is_none()
                                && batch_metadata_entry_matches_name(&target_name, &doc)
                                && version_doc_has_immutable_dist(
                                    &target_name,
                                    &target_version,
                                    &doc,
                                )
                            {
                                stale_version_hit =
                                    Some((doc, !from_history, super::cache::METADATA_CACHE_TTL));
                            }
                        }
                    }
                    if let Some(preferred_path) = preferred_packument_path
                        && let Some(mut entry) =
                            super::cache::open_metadata_cache_entry(&preferred_path)
                        && (entry.remaining_freshness().is_some() || stale_version_hit.is_none())
                    {
                        let remaining = entry.remaining_freshness();
                        let is_fresh = remaining.is_some();
                        let seed = version_selection::PreferredSingleVersionPackumentSeed {
                            expected_name: target_name.clone(),
                            target_version: target_version.clone(),
                        };
                        if let Some(doc) = super::cache::decode_metadata_cache_payload_with_seed(
                            &mut entry.reader,
                            seed,
                        ) && doc
                            .versions
                            .get(&target_version)
                            .is_some_and(|manifest| !manifest.libc_restriction_may_be_missing())
                        {
                            if is_fresh {
                                return Some((
                                    doc,
                                    false,
                                    remaining.unwrap_or(super::cache::METADATA_CACHE_TTL),
                                ));
                            }
                            if stale_version_hit.is_none()
                                && doc
                                    .versions
                                    .get(&target_version)
                                    .and_then(|v| v.dist.as_ref())
                                    .is_some_and(|d| d.integrity.is_some() && d.tarball.is_some())
                            {
                                stale_version_hit =
                                    Some((doc, false, super::cache::METADATA_CACHE_TTL));
                            }
                        }
                    }
                    if let Some(abbreviated_path) = abbreviated_packument_path
                        && let Some(mut entry) =
                            super::cache::open_metadata_cache_entry(&abbreviated_path)
                        && (entry.remaining_freshness().is_some() || stale_version_hit.is_none())
                    {
                        let remaining = entry.remaining_freshness();
                        let is_fresh = remaining.is_some();
                        let seed = version_selection::SingleVersionPackumentSeed {
                            expected_name: target_name.clone(),
                            target_version: target_version.clone(),
                        };
                        if let Some(doc) = super::cache::decode_metadata_cache_payload_with_seed(
                            &mut entry.reader,
                            seed,
                        ) && doc
                            .versions
                            .get(&target_version)
                            .is_some_and(|manifest| !manifest.libc_restriction_may_be_missing())
                        {
                            if is_fresh {
                                return Some((
                                    doc,
                                    false,
                                    remaining.unwrap_or(super::cache::METADATA_CACHE_TTL),
                                ));
                            }
                            if stale_version_hit.is_none()
                                && doc
                                    .versions
                                    .get(&target_version)
                                    .and_then(|v| v.dist.as_ref())
                                    .is_some_and(|d| d.integrity.is_some() && d.tarball.is_some())
                            {
                                stale_version_hit =
                                    Some((doc, false, super::cache::METADATA_CACHE_TTL));
                            }
                        }
                    }
                    stale_version_hit
                })
                .await
                .ok()
                .flatten();
                if let Some((cached, selected_from_history, fresh_for)) = cached_hit {
                    self.remember_metadata_for_command(&memory_cache_key, &cached, fresh_for);
                    timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                    timings.cache_hit = true;
                    timings.selected_from_history = selected_from_history;
                    crate::timing::record_metadata_cache_hit();
                    tracing::debug!("metadata cache hit (direct version): npm:{name}@{version}");
                    return Ok((
                        TimedPackageMetadata {
                            metadata: cached,
                            timings,
                        },
                        None,
                    ));
                }
            }
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
            crate::timing::record_metadata_cache_miss();

            let _flight = metadata_fetch_flight_guard(&cache_key).await;
            let coalesced_read_start = std::time::Instant::now();
            if let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
                && package_metadata_matches_version_doc(name, version, &cached)
            {
                timings.cache_read_ms = timings
                    .cache_read_ms
                    .saturating_add(coalesced_read_start.elapsed().as_millis());
                timings.cache_hit = true;
                return Ok((
                    TimedPackageMetadata {
                        metadata: cached,
                        timings,
                    },
                    None,
                ));
            }
            if let Some(cached) = self
                .read_fresh_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
                && package_metadata_matches_version_doc(name, version, &cached.value)
            {
                self.remember_metadata_for_command(
                    &memory_cache_key,
                    &cached.value,
                    cached.remaining_freshness,
                );
                timings.cache_read_ms = timings
                    .cache_read_ms
                    .saturating_add(coalesced_read_start.elapsed().as_millis());
                timings.cache_hit = true;
                tracing::debug!(
                    "metadata cache hit (direct version, coalesced): npm:{name}@{version}"
                );
                return Ok((
                    TimedPackageMetadata {
                        metadata: cached.value,
                        timings,
                    },
                    None,
                ));
            }
            timings.cache_read_ms = timings
                .cache_read_ms
                .saturating_add(coalesced_read_start.elapsed().as_millis());

            let validator_start = std::time::Instant::now();
            let cache_validator = self.read_cache_validator_async(&cache_key).await;
            timings.validator_read_ms = validator_start.elapsed().as_millis();

            let raw_history_key = (cache_validator.is_none()
                && (self.cache_dir.is_some() || self.metadata_memory_cache.is_some()))
            .then(|| self.npm_access_cache_key("npm-direct-raw-full", name, access));
            let history_key = from_history.then_some(()).and(raw_history_key.clone());
            let mut history_flight = match history_key.as_deref() {
                Some(key) => self.history_cache.flight(key).await,
                None => None,
            };
            let history_lookup_active = history_key.is_some();
            let (history_generation, reused_history) = match raw_history_key.as_deref() {
                Some(key) => self.history_cache.lookup(key),
                _ => (0, None),
            };
            if let Some(history) = reused_history {
                drop(history_flight.take());
                let selected_name = name.to_owned();
                let selected_version = version.to_owned();
                let body = Arc::clone(&history.body);
                let (selected, parse_ms) = tokio::task::spawn_blocking(move || {
                    let start = std::time::Instant::now();
                    let selected = version_selection::parse_selected_version(
                        lpm_common::strip_utf8_bom_bytes(body.bytes()),
                        &selected_name,
                        &selected_version,
                    );
                    (selected, start.elapsed().as_millis())
                })
                .await
                .map_err(|error| {
                    LpmError::Internal(format!("history projection task failed: {error}"))
                })?;
                timings.json_decode_ms = parse_ms;
                let selected_result = selected.map_err(|error| {
                    LpmError::Registry(format!("history projection failed: {error}"))
                });
                let selected = match selected_result {
                    Ok(selected) => Some(selected),
                    Err(_) if !from_history => None,
                    Err(error) => return Err(error),
                };
                if let Some(selected) = selected {
                    let mut metadata =
                        package_metadata_from_version_doc(name, version, selected.manifest)?;
                    if let Some(published_at) = selected.published_at {
                        metadata.time.insert(version.to_owned(), published_at);
                    }
                    let write_start = std::time::Instant::now();
                    let derived_fresh_for = history
                        .expires_at
                        .saturating_duration_since(std::time::Instant::now());
                    let derived_directive = if history.stale_reuse_allowed {
                        MetadataCacheDirective::Store {
                            fresh_for: derived_fresh_for,
                        }
                    } else {
                        MetadataCacheDirective::StoreUntilStale {
                            fresh_for: derived_fresh_for,
                        }
                    };
                    let (metadata, written) = self
                        .write_metadata_cache_entry_async(
                            &cache_key,
                            metadata,
                            history.etag.as_deref(),
                            derived_directive,
                            Some(history_generation),
                        )
                        .await?;
                    timings.cache_write_dispatch_ms = write_start.elapsed().as_millis();
                    let fresh_for = history
                        .expires_at
                        .saturating_duration_since(std::time::Instant::now());
                    self.remember_metadata_for_command(&memory_cache_key, &metadata, fresh_for);
                    timings.cache_hit = true;
                    timings.selected_from_history = true;
                    crate::timing::record_metadata_cache_hit();
                    let projection_source = (!from_history)
                        .then(|| written.and_then(|write| write.source))
                        .flatten();
                    return Ok((
                        TimedPackageMetadata { metadata, timings },
                        projection_source,
                    ));
                }
            }

            if history_flight.as_ref().is_some_and(|flight| !flight.first) {
                drop(history_flight.take());
            }
            if from_history && self.history_known_oversized(name, access).await {
                crate::timing::record_oversized_history_skip();
                return Err(LpmError::Registry(format!(
                    "npm history for {name} exceeds the exact-version size cap"
                )));
            }

            let rpc_start = std::time::Instant::now();
            macro_rules! finish {
                ($expr:expr) => {{
                    let r = $expr;
                    crate::timing::record_rpc(rpc_start.elapsed());
                    r
                }};
            }

            let npm_url = if from_history {
                npm_packument_url(&self.npm_registry_url, name)
            } else {
                format!(
                    "{}/{}",
                    npm_packument_url(&self.npm_registry_url, name),
                    version
                )
            };
            tracing::debug!("fetching {name}@{version} direct from npm registry");
            let req = self
                .npm_registry_get(&npm_url, "application/json", access)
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
                Err(e) => {
                    timings.http_ms += http_start.elapsed().as_millis();
                    return finish!(Err(e));
                }
            };
            if from_history && cache_validator.is_some() {
                self.history_cache.invalidate();
            }
            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                timings.not_modified = true;
                let cache_304_start = std::time::Instant::now();
                if let Some(cached) = self
                    .cached_metadata_after_304(
                        &cache_key,
                        &response,
                        cache_validator.as_ref(),
                        |metadata| package_metadata_matches_version_doc(name, version, metadata),
                    )
                    .await
                {
                    self.remember_metadata_for_command(
                        &memory_cache_key,
                        &cached.value,
                        cached.remaining_freshness,
                    );
                    timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                    tracing::debug!(
                        "metadata cache revalidated (direct version 304): npm:{name}@{version}"
                    );
                    return finish!(Ok((
                        TimedPackageMetadata {
                            metadata: cached.value,
                            timings,
                        },
                        None,
                    )));
                }
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                timings.not_modified = false;
                let req = self
                    .npm_registry_get(&npm_url, "application/json", access)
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
                    Err(e) => {
                        timings.http_ms += retry_http_start.elapsed().as_millis();
                        return finish!(Err(e));
                    }
                };
            }
            let etag = Self::response_etag(&response);
            let cache_directive = Self::metadata_cache_directive(response.headers());
            if from_history
                && response
                    .content_length()
                    .is_some_and(|len| len > MAX_VERSION_METADATA_BYTES as u64)
            {
                crate::timing::record_oversized_history();
                self.remember_oversized_history(name, access);
                return finish!(Err(LpmError::Registry(format!(
                    "npm history for {name} exceeds the exact-version size cap"
                ))));
            }
            let history_expiry = cache_directive
                .local_freshness()
                .filter(|fresh_for| !fresh_for.is_zero())
                .map(|fresh_for| std::time::Instant::now() + fresh_for);
            let context = format!("get_npm_selected_version {name}@{version}");
            let parsed = if from_history {
                let selected_name = name.to_owned();
                let selected_version = version.to_owned();
                let history_cache = (history_flight.is_some() && history_expiry.is_some())
                    .then(|| Arc::clone(&self.history_cache));
                super::body::parse_capped_metadata_owned_attempt(
                    response,
                    MAX_VERSION_METADATA_BYTES,
                    &context,
                    move |bytes| {
                        let selected = version_selection::parse_selected_version(
                            lpm_common::strip_utf8_bom_bytes(&bytes),
                            &selected_name,
                            &selected_version,
                        )?;
                        let retained = history_cache.and_then(|cache| cache.retain(bytes));
                        Ok((selected, retained))
                    },
                )
                .await
            } else {
                super::body::parse_capped_metadata_attempt(
                    response,
                    MAX_VERSION_METADATA_BYTES,
                    &context,
                    |bytes| {
                        serde_json::from_slice::<VersionMetadata>(bytes).map(|manifest| {
                            (
                                version_selection::SelectedVersion {
                                    manifest,
                                    published_at: None,
                                },
                                None,
                            )
                        })
                    },
                )
                .await
            };
            let (parsed, body_timings) = parsed;
            timings.body_read_ms = body_timings.body_read_ms;
            timings.json_decode_ms = body_timings.json_parse_ms;
            timings.body_bytes = body_timings.body_bytes;
            let (version_metadata, retained_history) = match parsed {
                Ok(parsed) => parsed,
                Err(error) => {
                    if from_history && body_timings.cap_exceeded {
                        crate::timing::record_oversized_history();
                        self.remember_oversized_history(name, access);
                    }
                    return finish!(Err(error));
                }
            };
            let mut metadata =
                match package_metadata_from_version_doc(name, version, version_metadata.manifest) {
                    Ok(metadata) => metadata,
                    Err(e) => return finish!(Err(e)),
                };
            if let Some(published_at) = version_metadata.published_at {
                metadata.time.insert(version.to_owned(), published_at);
            }
            if let (Some(key), Some(body), Some(expires_at)) =
                (history_key, retained_history, history_expiry)
            {
                self.history_cache.insert(
                    key,
                    history_generation,
                    super::history_cache::HistoryEntry {
                        body,
                        expires_at,
                        etag: etag
                            .as_ref()
                            .filter(|etag| {
                                etag.len() <= super::cache::METADATA_CACHE_ETAG_LINE_CAP as usize
                            })
                            .cloned(),
                        stale_reuse_allowed: cache_directive.stale_reuse()
                            != super::cache::StaleReuse::Forbid,
                    },
                );
            }
            let cache_write_start = std::time::Instant::now();
            let (metadata, written) = match self
                .write_metadata_cache_entry_async(
                    &cache_key,
                    metadata,
                    etag.as_deref(),
                    cache_directive,
                    history_lookup_active.then_some(history_generation),
                )
                .await
            {
                Ok(result) => result,
                Err(error) => return finish!(Err(error)),
            };
            timings.cache_write_dispatch_ms = cache_write_start.elapsed().as_millis();
            self.remember_metadata_for_command(
                &memory_cache_key,
                &metadata,
                cache_directive.local_freshness().unwrap_or_default(),
            );
            let projection_source = (!from_history)
                .then(|| written.and_then(|write| write.source))
                .flatten();
            finish!(Ok((
                TimedPackageMetadata { metadata, timings },
                projection_source,
            )))
        }
        .await;
        (result, timings)
    }

    /// Fetch a full npm packument through the proxy/direct fallback chain.
    ///
    /// Kept separate from [`Self::get_npm_package_metadata`] so installs that
    /// need release-age or trust-policy metadata do not poison the default
    /// abbreviated cache with a much larger document.
    pub fn get_npm_package_metadata_full<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move { self.get_npm_package_metadata_full_inner(name, true).await })
    }

    pub fn revalidate_npm_package_metadata_full<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move { self.get_npm_package_metadata_full_inner(name, false).await })
    }

    async fn get_npm_package_metadata_full_inner(
        &self,
        name: &str,
        use_cache: bool,
    ) -> Result<PackageMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_worker_full_metadata_cache_key(name)?;
        if use_cache && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
        {
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit: npm-full:{name}");
            return Ok(cached);
        }
        crate::timing::record_metadata_cache_miss();

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let proxy_url = format!("{}/api/registry/{}", self.base_url, name);
        match self
            .send_worker_metadata_get_scoped(
                &proxy_url,
                Some("application/json"),
                "npm-worker-full",
                name,
                true,
            )
            .await
        {
            Ok((mut response, mut response_cache_key, response_cache_validator))
                if response.status() == reqwest::StatusCode::NOT_MODIFIED =>
            {
                if let Some(cached) = self
                    .cached_metadata_after_304(
                        &response_cache_key,
                        &response,
                        response_cache_validator.as_ref(),
                        |metadata| batch_metadata_entry_matches_name(name, metadata),
                    )
                    .await
                {
                    tracing::debug!("metadata cache revalidated (full proxy 304): npm:{name}");
                    return finish!(Ok(cached.value));
                }
                (response, response_cache_key, _) = self
                    .send_worker_metadata_get_scoped(
                        &proxy_url,
                        Some("application/json"),
                        "npm-worker-full",
                        name,
                        false,
                    )
                    .await
                    .inspect_err(|_error| {
                        crate::timing::record_rpc(rpc_start.elapsed());
                    })?;
                if response.status().is_success() {
                    let etag = Self::response_etag(&response);
                    let cache_directive = Self::metadata_cache_directive(response.headers());
                    if let Ok(metadata) = parse_capped_metadata::<PackageMetadata>(
                        response,
                        &format!("get_npm_package_metadata_full (proxy) {name}"),
                    )
                    .await
                    {
                        let metadata = match Self::validate_package_metadata_identity(
                            name,
                            metadata,
                            "LPM npm proxy",
                        ) {
                            Ok(metadata) => metadata,
                            Err(error) => return finish!(Err(error)),
                        };
                        self.write_metadata_cache_with_directive(
                            &response_cache_key,
                            &metadata,
                            etag.as_deref(),
                            cache_directive,
                        );
                        return finish!(Ok(metadata));
                    }
                }
            }
            Ok((response, response_cache_key, _)) if response.status().is_success() => {
                let etag = Self::response_etag(&response);
                let cache_directive = Self::metadata_cache_directive(response.headers());
                if let Ok(metadata) = parse_capped_metadata::<PackageMetadata>(
                    response,
                    &format!("get_npm_package_metadata_full (proxy) {name}"),
                )
                .await
                {
                    let metadata = match Self::validate_package_metadata_identity(
                        name,
                        metadata,
                        "LPM npm proxy",
                    ) {
                        Ok(metadata) => metadata,
                        Err(error) => return finish!(Err(error)),
                    };
                    self.write_metadata_cache_with_directive(
                        &response_cache_key,
                        &metadata,
                        etag.as_deref(),
                        cache_directive,
                    );
                    return finish!(Ok(metadata));
                }
            }
            Ok(_) => {}
            Err(error) if error.is_not_found() => {}
            Err(error) if Self::npm_proxy_can_fallback_to_direct(&error) => {}
            Err(error) => return finish!(Err(error)),
        }

        let direct_cache_key = self.npm_direct_full_metadata_cache_key(name);
        if use_cache
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&direct_cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return finish!(Ok(cached));
        }
        let direct_cache_validator = self.read_cache_validator_async(&direct_cache_key).await;
        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        let req = self
            .http
            .for_url_inner(&npm_url)
            .await?
            .get(&npm_url)
            .header("Accept", "application/json");
        let req = Self::apply_cached_etag(req, direct_cache_validator.as_ref());
        let mut response = match self.send_package_metadata_request(req).await {
            Ok(r) => r,
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &direct_cache_key,
                    &response,
                    direct_cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!(
                    "metadata cache revalidated (full direct fallback 304): npm:{name}"
                );
                return finish!(Ok(cached.value));
            }
            response = match self
                .send_package_metadata_request(
                    self.http
                        .for_url_inner(&npm_url)
                        .await?
                        .get(&npm_url)
                        .header("Accept", "application/json"),
                )
                .await
            {
                Ok(r) => r,
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata = match parse_capped_metadata::<PackageMetadata>(
            response,
            &format!("get_npm_package_metadata_full (direct) {name}"),
        )
        .await
        {
            Ok(m) => m,
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "direct npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        self.write_metadata_cache_with_directive(
            &direct_cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok(metadata))
    }

    /// Fetch a full npm packument directly from `registry.npmjs.org`.
    pub fn get_npm_metadata_direct_full<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_inner(name, true, true)
                .await
        })
    }

    /// Revalidate a full npm packument directly from `registry.npmjs.org`,
    /// bypassing local cache freshness while preserving conditional validators.
    pub fn revalidate_npm_metadata_direct_full<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_inner(name, false, true)
                .await
        })
    }

    /// Fetch a full npm packument directly from `registry.npmjs.org`
    /// without reading the existing full-metadata cache first.
    ///
    /// Used when a routed full-metadata source populated `npm-full:*`
    /// with incomplete policy fields and the caller needs a fresh direct
    /// response to repair that cache entry.
    pub fn refetch_npm_metadata_direct_full<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_inner(name, false, false)
                .await
        })
    }

    /// Anonymous-only direct full packument refetch for Worker proxy fallback
    /// paths, ensuring `LPM_NPM_ROUTE=proxy` never consults fallback credentials.
    pub fn refetch_npm_metadata_direct_full_anonymous<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_once(name, false, false, PublicNpmAccess::ANONYMOUS)
                .await
                .map(|(metadata, _)| metadata)
        })
    }

    pub fn refetch_npm_metadata_direct_full_for_resolver<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<std::sync::Arc<PackageMetadata>, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_for_resolver_inner(name, false, false)
                .await
        })
    }

    /// Anonymous-only direct full packument refetch for Worker proxy fallback
    /// paths, ensuring `LPM_NPM_ROUTE=proxy` never consults fallback credentials.
    pub fn refetch_npm_metadata_direct_full_for_resolver_anonymous<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<std::sync::Arc<PackageMetadata>, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_direct_full_for_resolver_once(
                name,
                false,
                false,
                PublicNpmAccess::ANONYMOUS,
            )
            .await
        })
    }

    async fn get_npm_metadata_direct_full_for_resolver_inner(
        &self,
        name: &str,
        use_cache: bool,
        use_validator: bool,
    ) -> Result<std::sync::Arc<PackageMetadata>, LpmError> {
        self.with_npm_install_auth_fallback(
            name,
            PublicNpmAccess::ANONYMOUS,
            |access| async move {
                self.get_npm_metadata_direct_full_for_resolver_once(
                    name,
                    use_cache,
                    use_validator,
                    access,
                )
                .await
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn get_npm_metadata_direct_full_for_resolver_once(
        &self,
        name: &str,
        use_cache: bool,
        use_validator: bool,
        access: PublicNpmAccess<'_>,
    ) -> Result<std::sync::Arc<PackageMetadata>, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_access_cache_key("npm-direct-full-resolver", name, access);
        let resolver_memory_key = self.direct_metadata_memory_cache_key(&cache_key);
        let flight_token = metadata_fetch_flight_token(&cache_key);

        if use_cache
            && let Some(cached) = self.read_metadata_memory_cache_arc(&resolver_memory_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        if use_cache
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
        {
            if batch_metadata_entry_matches_name(name, &cached.value) {
                crate::timing::record_metadata_cache_hit();
                tracing::debug!("metadata cache hit (direct full resolver): npm-full:{name}");
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return Ok(value);
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }

        let flight = flight_token.lock().await;
        if use_cache
            && flight.should_recheck_disk()
            && let Some(cached) = self.read_metadata_memory_cache_arc(&resolver_memory_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        if use_cache
            && flight.should_recheck_disk()
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
        {
            if batch_metadata_entry_matches_name(name, &cached.value) {
                crate::timing::record_metadata_cache_hit();
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return Ok(value);
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }
        crate::timing::record_metadata_cache_miss();

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let cache_validator = if use_validator {
            self.read_cache_validator_async(&cache_key).await
        } else {
            None
        };
        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        let req = self
            .npm_registry_get(&npm_url, "application/json", access)
            .await?;
        let req = Self::apply_cached_etag(req, cache_validator.as_ref());
        let mut response = match self
            .send_package_metadata_request_with_npmrc_auth(req, access.auth())
            .await
        {
            Ok(r) => r,
            Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
        };
        if use_validator && response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!(
                    "metadata cache revalidated (direct full resolver 304): npm:{name}"
                );
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return finish!(Ok(value));
            }
            let retry_req = self
                .npm_registry_get(&npm_url, "application/json", access)
                .await?;
            response = match self
                .send_package_metadata_request_with_npmrc_auth(retry_req, access.auth())
                .await
            {
                Ok(r) => r,
                Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata =
            match parse_capped_metadata::<preferred::resolver_cache::ResolverFullMetadata>(
                response,
                &format!("get_npm_metadata_direct_full_for_resolver {name}"),
            )
            .await
            {
                Ok(m) => m.0,
                Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
            };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "direct npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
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
        if use_cache || use_validator {
            let fresh_for = written
                .as_ref()
                .map(|w| w.fresh_for)
                .or_else(|| cache_directive.local_freshness())
                .unwrap_or_default();
            self.remember_metadata_for_command_arc(
                &resolver_memory_key,
                std::sync::Arc::clone(&metadata),
                fresh_for,
            );
        } else {
            self.forget_metadata_for_command(&resolver_memory_key);
        }
        finish!(Ok(metadata))
    }

    async fn get_npm_metadata_direct_full_inner(
        &self,
        name: &str,
        use_cache: bool,
        use_validator: bool,
    ) -> Result<PackageMetadata, LpmError> {
        self.get_npm_metadata_direct_full_inner_with_hit(name, use_cache, use_validator)
            .await
            .map(|(metadata, _)| metadata)
    }

    async fn get_npm_metadata_direct_full_inner_with_hit(
        &self,
        name: &str,
        use_cache: bool,
        use_validator: bool,
    ) -> Result<(PackageMetadata, bool), LpmError> {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        self.with_npm_install_auth_fallback(
            name,
            PublicNpmAccess::ANONYMOUS,
            |access| {
                let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                async move {
                    let (metadata, hit) = self
                        .get_npm_metadata_direct_full_once(name, use_cache, use_validator, access)
                        .await?;
                    Ok((metadata, hit && attempt == 0))
                }
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn get_npm_metadata_direct_full_once(
        &self,
        name: &str,
        use_cache: bool,
        use_validator: bool,
        access: PublicNpmAccess<'_>,
    ) -> Result<(PackageMetadata, bool), LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_access_cache_key("npm-direct-full", name, access);
        if use_cache
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit (direct): npm-full:{name}");
            return Ok((cached, true));
        }
        crate::timing::record_metadata_cache_miss();

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let cache_validator = if use_validator {
            self.read_cache_validator_async(&cache_key).await
        } else {
            None
        };
        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        let req = self
            .npm_registry_get(&npm_url, "application/json", access)
            .await?;
        let req = Self::apply_cached_etag(req, cache_validator.as_ref());
        let mut response = match self
            .send_package_metadata_request_with_npmrc_auth(req, access.auth())
            .await
        {
            Ok(r) => r,
            Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
        };
        if use_validator && response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!("metadata cache revalidated (direct full 304): npm:{name}");
                return finish!(Ok((cached.value, false)));
            }
            let retry_req = self
                .npm_registry_get(&npm_url, "application/json", access)
                .await?;
            response = match self
                .send_package_metadata_request_with_npmrc_auth(retry_req, access.auth())
                .await
            {
                Ok(r) => r,
                Err(e) => return finish!(Err(Self::identify_empty_metadata_not_found(name, e))),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata = match parse_capped_metadata::<PackageMetadata>(
            response,
            &format!("get_npm_metadata_direct_full {name}"),
        )
        .await
        {
            Ok(m) => m,
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "direct npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        self.write_metadata_cache_with_directive(
            &cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok((metadata, false)))
    }

    /// Fetch npm package metadata from the configured LPM Worker proxy
    /// without falling back to public npm.
    ///
    /// Diagnostic commands use this when the lockfile already records
    /// the configured LPM registry as the package source. Re-querying
    /// that same origin is not a new disclosure, but falling back to
    /// `registry.npmjs.org` on a proxy miss would be.
    pub fn get_npm_package_metadata_proxy_only<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_package_metadata_proxy_only_inner(name, MetadataCachePolicy::UseFresh)
                .await
        })
    }

    /// Revalidate Worker-proxy npm metadata without permitting public-npm fallback.
    pub fn revalidate_npm_package_metadata_proxy_only<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_package_metadata_proxy_only_inner(name, MetadataCachePolicy::Revalidate)
                .await
        })
    }

    async fn get_npm_package_metadata_proxy_only_inner(
        &self,
        name: &str,
        cache_policy: MetadataCachePolicy,
    ) -> Result<PackageMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_worker_metadata_cache_key(name)?;
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            tracing::debug!("metadata cache hit (proxy-only): npm:{name}");
            return Ok(cached);
        }
        crate::timing::record_metadata_cache_miss();

        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let proxy_url = format!("{}/api/registry/{}", self.base_url, name);
        let (mut response, mut response_cache_key, response_cache_validator) = match self
            .send_worker_metadata_get_scoped(&proxy_url, None, "npm-worker", name, true)
            .await
        {
            Ok(result) => result,
            Err(err) => return finish!(Err(err)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &response_cache_key,
                    &response,
                    response_cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!("metadata cache revalidated (proxy-only 304): npm:{name}");
                return finish!(Ok(cached.value));
            }
            (response, response_cache_key, _) = match self
                .send_worker_metadata_get_scoped(&proxy_url, None, "npm-worker", name, false)
                .await
            {
                Ok(result) => result,
                Err(err) => return finish!(Err(err)),
            };
        }

        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata = match parse_capped_metadata::<PackageMetadata>(
            response,
            &format!("get_npm_package_metadata_proxy_only {name}"),
        )
        .await
        {
            Ok(metadata) => metadata,
            Err(err) => return finish!(Err(err)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "LPM npm proxy") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        self.write_metadata_cache_with_directive(
            &response_cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok(metadata))
    }

    /// Fetch npm metadata honoring an explicit upstream route.
    ///
    /// [`UpstreamRoute::LpmWorker`] → full three-tier chain via
    /// [`Self::get_npm_package_metadata`] (cache → proxy → direct
    /// fallback).
    /// [`UpstreamRoute::NpmDirect`] → cache + direct npm only, skipping
    /// the Worker hop.
    /// [`UpstreamRoute::Custom`] → fetch from a `.npmrc`-declared registry
    /// via [`Self::get_npm_metadata_from`].
    ///
    /// Single entry point for the BFS walker and the provider's
    /// escape-hatch path so routing policy lives in one place.
    pub fn get_npm_metadata_routed<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self.get_npm_package_metadata(name).await,
                crate::UpstreamRoute::NpmDirect => self.get_npm_metadata_direct(name).await,
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.get_npm_metadata_from(&target.base_url, name, auth.as_deref())
                        .await
                }
            }
        })
    }

    /// Revalidate abbreviated npm metadata through the route table, bypassing
    /// local cache freshness while retaining conditional validators.
    pub fn revalidate_npm_metadata_routed<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self.revalidate_npm_package_metadata(name).await,
                crate::UpstreamRoute::NpmDirect => self
                    .revalidate_npm_metadata_direct_with_timings(name)
                    .await
                    .map(|result| result.metadata),
                crate::UpstreamRoute::Custom { target, auth } => self
                    .revalidate_npm_metadata_from_with_timings(
                        &target.base_url,
                        name,
                        auth.as_deref(),
                    )
                    .await
                    .map(|result| result.metadata),
            }
        })
    }

    async fn fetch_npm_version_metadata_full_direct(
        &self,
        name: &str,
        version: &str,
        encoded_version: &str,
        access: PublicNpmAccess<'_>,
    ) -> Result<PackageMetadata, LpmError> {
        let npm_url = format!(
            "{}/{}",
            npm_packument_url(&self.npm_registry_url, name),
            encoded_version
        );
        let safe_base_url = lpm_common::safe_url_origin(&self.npm_registry_url);
        let request = self
            .npm_registry_get(&npm_url, "application/json", access)
            .await?;
        let response = self
            .send_package_metadata_request_with_npmrc_auth(request, access.auth())
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(match status.as_u16() {
                404 | 410 => {
                    LpmError::NotFound(format!("{name}@{version} not found at {safe_base_url}"))
                }
                401 => LpmError::AuthRequired,
                403 => LpmError::Forbidden(format!(
                    "forbidden ({status}) fetching {name}@{version} from {safe_base_url}"
                )),
                _ => LpmError::Registry(format!(
                    "registry {safe_base_url} returned HTTP {status} for {name}@{version}"
                )),
            });
        }
        let (manifest, _) =
            super::body::parse_capped_metadata_with_timing_limit::<VersionMetadata>(
                response,
                MAX_VERSION_METADATA_BYTES,
                &format!("get_npm_version_metadata_full_routed {name}@{version} @ {safe_base_url}"),
            )
            .await?;
        package_metadata_from_version_doc(name, version, manifest)
    }

    /// Fetch full version metadata (`GET /<name>/<version>` with `Accept: application/json`)
    /// along the package's configured route, including fields like `engines` and
    /// `devDependencies`.
    pub fn get_npm_version_metadata_full_routed<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            let encoded_version = urlencoding::encode(version);
            match &route {
                crate::UpstreamRoute::NpmDirect => {
                    self.with_npm_install_auth_fallback(
                        name,
                        PublicNpmAccess::ANONYMOUS,
                        |access| {
                            let encoded = encoded_version.as_ref();
                            async move {
                                self.fetch_npm_version_metadata_full_direct(
                                    name, version, encoded, access,
                                )
                                .await
                            }
                        },
                        |error| self.is_npm_private_auth_error(error),
                        |orig, retry, source| match orig {
                            Some(orig) => {
                                Self::annotate_npm_fallback_rejection(orig, retry, source)
                            }
                            None => Self::annotate_npm_fallback_error(retry, source),
                        },
                    )
                    .await
                }
                crate::UpstreamRoute::LpmWorker => {
                    self.fetch_npm_version_metadata_full_direct(
                        name,
                        version,
                        encoded_version.as_ref(),
                        PublicNpmAccess::ANONYMOUS,
                    )
                    .await
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    if self.is_npm_registry(&target.base_url) {
                        self.with_npm_install_auth_fallback(
                            name,
                            PublicNpmAccess::with_auth(auth.as_deref()),
                            |access| {
                                let encoded = encoded_version.as_ref();
                                async move {
                                    self.fetch_npm_version_metadata_full_direct(
                                        name, version, encoded, access,
                                    )
                                    .await
                                }
                            },
                            |error| self.is_npm_private_auth_error(error),
                            |orig, retry, source| match orig {
                                Some(orig) => {
                                    Self::annotate_npm_fallback_rejection(orig, retry, source)
                                }
                                None => Self::annotate_npm_fallback_error(retry, source),
                            },
                        )
                        .await
                    } else {
                        let destination = RequestDestination::parse(&format!(
                            "{}/{encoded_version}",
                            npm_packument_url(&target.base_url, name)
                        ))?;
                        let request = Self::build_direct_get_request(
                            &destination,
                            "application/json",
                            auth.as_deref(),
                            None,
                        )?;
                        let response = self
                            .send_metadata_request_with_npmrc_auth(request, auth.as_deref())
                            .await?;
                        let safe_base_url = lpm_common::safe_url_origin(&target.base_url);
                        let status = response.status();
                        if !status.is_success() {
                            return Err(match status.as_u16() {
                                404 | 410 => LpmError::NotFound(format!(
                                    "{name}@{version} not found at {safe_base_url}"
                                )),
                                401 => LpmError::AuthRequired,
                                403 => LpmError::Forbidden(format!(
                                    "forbidden ({status}) fetching {name}@{version} from {safe_base_url}"
                                )),
                                _ => LpmError::Registry(format!(
                                    "registry {safe_base_url} returned HTTP {status} for {name}@{version}"
                                )),
                            });
                        }
                        let (manifest, _) = super::body::parse_capped_metadata_with_timing_limit::<
                            VersionMetadata,
                        >(
                            response,
                            MAX_VERSION_METADATA_BYTES,
                            &format!(
                                "get_npm_version_metadata_full_routed {name}@{version} @ {safe_base_url}"
                            ),
                        )
                        .await?;
                        package_metadata_from_version_doc(name, version, manifest)
                    }
                }
            }
        })
    }

    /// Fetch a single exact-version document (`/{name}/{version}`) on any
    /// supported route (including custom mirrors), bypassing stale packument
    /// listings when a locked version is missing from the package listing.
    pub fn get_npm_version_metadata_routed<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::NpmDirect => self
                    .get_npm_version_metadata_direct_with_timings(name, version)
                    .await
                    .map(|result| result.metadata),
                crate::UpstreamRoute::LpmWorker => self
                    .get_npm_selected_version_with_timings_and_source_once(
                        name,
                        version,
                        false,
                        PublicNpmAccess::ANONYMOUS,
                    )
                    .await
                    .0
                    .map(|(fetched, _)| fetched.metadata),
                crate::UpstreamRoute::Custom { target, auth } => {
                    if self.is_npm_registry(&target.base_url) {
                        return self
                            .get_npm_version_metadata_direct_attempt(
                                name,
                                version,
                                PublicNpmAccess::with_auth(auth.as_deref()),
                            )
                            .await
                            .map(|result| result.metadata)
                            .map_err(|failure| failure.error);
                    }
                    let encoded_version = urlencoding::encode(version);
                    let base = target.base_url.trim_end_matches('/');
                    let destination =
                        RequestDestination::parse(&format!("{base}/{name}/{encoded_version}"))?;
                    let request = Self::build_direct_get_request(
                        &destination,
                        "application/json",
                        auth.as_deref(),
                        None,
                    )?;
                    let response = self
                        .send_metadata_request_with_npmrc_auth(request, auth.as_deref())
                        .await?;
                    let status = response.status();
                    if !status.is_success() {
                        let safe_base_url = lpm_common::safe_url_origin(&target.base_url);
                        return Err(match status.as_u16() {
                            404 | 410 => LpmError::NotFound(format!(
                                "{name}@{version} not found at {safe_base_url}"
                            )),
                            401 => LpmError::AuthRequired,
                            403 => LpmError::Forbidden(format!(
                                "forbidden ({status}) fetching {name}@{version} from {safe_base_url}"
                            )),
                            _ => LpmError::Registry(format!(
                                "registry {safe_base_url} returned HTTP {status} for {name}@{version}"
                            )),
                        });
                    }
                    let safe_base_url = lpm_common::safe_url_origin(&target.base_url);
                    let (manifest, _) = parse_capped_metadata_with_timing::<VersionMetadata>(
                        response,
                        &format!(
                            "get_npm_version_metadata_routed {name}@{version} @ {safe_base_url}"
                        ),
                    )
                    .await?;
                    package_metadata_from_version_doc(name, version, manifest)
                }
            }
        })
    }

    /// Fetch full npm metadata for resolver policy evaluation, skipping bulk
    /// non-resolver fields (`devDependencies`, `readme`, `description`,
    /// `scripts`) and writing the resolver cache asynchronously off the Tokio
    /// worker thread.
    pub fn get_npm_metadata_routed_full_for_resolver<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<std::sync::Arc<PackageMetadata>, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self
                    .get_npm_package_metadata_full(name)
                    .await
                    .map(std::sync::Arc::new),
                crate::UpstreamRoute::NpmDirect => {
                    self.get_npm_metadata_direct_full_for_resolver_inner(name, true, true)
                        .await
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.get_npm_metadata_from_full_for_resolver_inner(
                        &target.base_url,
                        name,
                        auth.as_deref(),
                        true,
                    )
                    .await
                }
            }
        })
    }

    /// Revalidate full npm metadata for resolver policy evaluation.
    pub fn revalidate_npm_metadata_routed_full_for_resolver<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<std::sync::Arc<PackageMetadata>, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self
                    .revalidate_npm_package_metadata_full(name)
                    .await
                    .map(std::sync::Arc::new),
                crate::UpstreamRoute::NpmDirect => {
                    self.get_npm_metadata_direct_full_for_resolver_inner(name, false, true)
                        .await
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.get_npm_metadata_from_full_for_resolver_inner(
                        &target.base_url,
                        name,
                        auth.as_deref(),
                        false,
                    )
                    .await
                }
            }
        })
    }

    /// Fetch full npm metadata honoring the same routing policy as
    /// [`Self::get_npm_metadata_routed`].
    pub fn get_npm_metadata_routed_full<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self.get_npm_package_metadata_full(name).await,
                crate::UpstreamRoute::NpmDirect => self.get_npm_metadata_direct_full(name).await,
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.get_npm_metadata_from_full(&target.base_url, name, auth.as_deref())
                        .await
                }
            }
        })
    }

    /// Revalidate a full npm packument through the route table, bypassing
    /// local cache freshness while preserving conditional validators.
    pub fn revalidate_npm_metadata_routed_full<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => {
                    self.revalidate_npm_package_metadata_full(name).await
                }
                crate::UpstreamRoute::NpmDirect => {
                    self.revalidate_npm_metadata_direct_full(name).await
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.revalidate_npm_metadata_from_full(&target.base_url, name, auth.as_deref())
                        .await
                }
            }
        })
    }

    pub fn get_npm_release_times_routed_full<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<ReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_release_times_routed_full_for_modified(name, route, None)
                .await
                .map(Arc::unwrap_or_clone)
        })
    }

    pub fn get_npm_release_times_routed_full_for_modified<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<Arc<ReleaseTimeMetadata>, LpmError>> {
        self.get_npm_release_times_routed_full_with_hint(name, route, expected_modified, None)
    }

    pub fn get_npm_release_times_routed_full_with_hint<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
        suffix_hint: Option<ReleaseTimeSuffixHint<'fut>>,
    ) -> lpm_common::BoxFuture<'fut, Result<Arc<ReleaseTimeMetadata>, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self
                    .get_npm_package_release_times_full(name)
                    .await
                    .map(Arc::new),
                crate::UpstreamRoute::NpmDirect => self
                    .get_npm_release_times_direct_full_inner_with_timings(
                        name,
                        true,
                        expected_modified,
                        suffix_hint,
                    )
                    .await
                    .map(|timed| timed.metadata),
                crate::UpstreamRoute::Custom { target, auth }
                    if self.is_npm_registry(&target.base_url) =>
                {
                    if auth.is_some() || !self.is_strict_default_npm_registry_url(&target.base_url)
                    {
                        self.get_npm_release_times_direct_full_once_with_strategy(
                            name,
                            true,
                            expected_modified,
                            suffix_hint.map(SuffixRangeStrategy::FromAbbreviated),
                            PublicNpmAccess::with_auth(auth.as_deref()),
                        )
                        .await
                        .map(|timed| timed.metadata)
                    } else {
                        self.get_npm_release_times_direct_full_inner_with_timings(
                            name,
                            true,
                            expected_modified,
                            suffix_hint,
                        )
                        .await
                        .map(|timed| timed.metadata)
                    }
                }
                crate::UpstreamRoute::Custom { target, auth } => self
                    .get_npm_release_times_from_full_for_modified(
                        &target.base_url,
                        name,
                        auth.as_deref(),
                        expected_modified,
                    )
                    .await
                    .map(Arc::new),
            }
        })
    }

    /// Fetch release-time metadata from the configured Worker without public fallback.
    pub fn get_npm_release_times_proxy_only<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<ReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_package_release_times_full_inner(name, false)
                .await
        })
    }

    pub fn get_npm_release_times_routed_full_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedReleaseTimeMetadata, LpmError>> {
        self.get_npm_release_times_routed_full_with_timings_for_modified(name, route, None)
    }

    pub fn get_npm_release_times_routed_full_with_timings_for_modified<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedReleaseTimeMetadata, LpmError>> {
        self.get_npm_release_times_routed_full_with_timings_and_hint(
            name,
            route,
            expected_modified,
            None,
        )
    }

    pub fn get_npm_release_times_routed_full_with_timings_and_hint<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
        suffix_hint: Option<ReleaseTimeSuffixHint<'fut>>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::NpmDirect => {
                    self.get_npm_release_times_direct_full_inner_with_timings(
                        name,
                        true,
                        expected_modified,
                        suffix_hint,
                    )
                    .await
                }
                route => {
                    let metadata = self
                        .get_npm_release_times_routed_full_with_hint(
                            name,
                            route,
                            expected_modified,
                            suffix_hint,
                        )
                        .await?;
                    Ok(TimedReleaseTimeMetadata {
                        metadata,
                        timings: PackageMetadataFetchTimings::default(),
                    })
                }
            }
        })
    }

    pub fn get_npm_platform_metadata_routed_full<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<ReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::NpmDirect => Ok(Arc::unwrap_or_clone(
                    self.get_npm_platform_metadata_direct_full_with_timings(
                        name,
                        expected_modified,
                    )
                    .await?
                    .metadata,
                )),
                crate::UpstreamRoute::LpmWorker => {
                    self.get_npm_package_release_times_full(name).await
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    let compact = self
                        .get_npm_release_times_from_full(&target.base_url, name, auth.as_deref())
                        .await?;
                    if compact.versions.is_some() {
                        return Ok(compact);
                    }
                    self.get_npm_metadata_from_full(&target.base_url, name, auth.as_deref())
                        .await
                        .map(ReleaseTimeMetadata::from_full_package_metadata)
                }
            }
        })
    }

    pub fn get_npm_platform_metadata_routed_full_with_timings<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
        expected_modified: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::NpmDirect => {
                    self.get_npm_platform_metadata_direct_full_with_timings(name, expected_modified)
                        .await
                }
                route => {
                    let metadata = self
                        .get_npm_platform_metadata_routed_full(name, route, expected_modified)
                        .await?;
                    Ok(TimedReleaseTimeMetadata {
                        metadata: Arc::new(metadata),
                        timings: PackageMetadataFetchTimings::default(),
                    })
                }
            }
        })
    }

    async fn get_npm_platform_metadata_direct_full_with_timings(
        &self,
        name: &str,
        expected_modified: Option<&str>,
    ) -> Result<TimedReleaseTimeMetadata, LpmError> {
        let cached = self
            .get_npm_release_times_direct_full_inner_with_timings(
                name,
                true,
                expected_modified,
                None,
            )
            .await?;
        if cached.metadata.versions.is_some() {
            return Ok(cached);
        }
        let mut fetched = self
            .get_npm_release_times_direct_full_inner_with_timings(
                name,
                false,
                expected_modified,
                None,
            )
            .await?;
        fetched.timings.cache_read_ms = fetched
            .timings
            .cache_read_ms
            .saturating_add(cached.timings.cache_read_ms);
        Ok(fetched)
    }

    async fn get_npm_package_release_times_full(
        &self,
        name: &str,
    ) -> Result<ReleaseTimeMetadata, LpmError> {
        self.get_npm_package_release_times_full_inner(name, true)
            .await
    }

    async fn get_npm_package_release_times_full_inner(
        &self,
        name: &str,
        allow_direct_fallback: bool,
    ) -> Result<ReleaseTimeMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_worker_release_times_cache_key(name)?;
        if let Some((cached, _etag)) = self
            .read_metadata_cache_as_async::<ReleaseTimeMetadata>(&cache_key)
            .await
            && cached.matches_package(name)
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        let full_cache_key = self.npm_worker_full_metadata_cache_key(name)?;
        if let Some((cached, _etag)) = self
            .read_metadata_cache_as_async::<ReleaseTimeMetadata>(&full_cache_key)
            .await
            && cached.matches_package(name)
            && !cached.time.is_empty()
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        let abbreviated_cache_key = self.npm_worker_metadata_cache_key(name)?;
        if let Some(cached) = self
            .cached_release_times_from_metadata_cache(name, &abbreviated_cache_key)
            .await
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached.value);
        }
        crate::timing::record_metadata_cache_miss();

        let proxy_url = format!("{}/api/registry/{}?release_times=1", self.base_url, name);
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        match self
            .send_worker_metadata_get_scoped(
                &proxy_url,
                Some("application/json"),
                "npm-worker-release-times",
                name,
                true,
            )
            .await
        {
            Ok((mut response, mut response_cache_key, response_cache_validator)) => {
                if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                    if let Some(cached) = self
                        .cached_metadata_after_304_as::<ReleaseTimeMetadata, _>(
                            &response_cache_key,
                            &response,
                            response_cache_validator.as_ref(),
                            |metadata| metadata.matches_package(name),
                        )
                        .await
                    {
                        return finish!(Ok(cached.value));
                    }
                    (response, response_cache_key, _) = self
                        .send_worker_metadata_get_scoped(
                            &proxy_url,
                            Some("application/json"),
                            "npm-worker-release-times",
                            name,
                            false,
                        )
                        .await?;
                }

                if response.status().is_success() {
                    let etag = Self::response_etag(&response);
                    let cache_directive = Self::metadata_cache_directive(response.headers());
                    if let Ok(metadata) = parse_capped_metadata::<ReleaseTimeMetadata>(
                        response,
                        &format!("get_npm_package_release_times_full (proxy) {name}"),
                    )
                    .await
                    {
                        let metadata = Self::validate_release_time_metadata(name, metadata)?;
                        if !metadata.time.is_empty() {
                            self.write_metadata_cache_with_directive(
                                &response_cache_key,
                                &metadata,
                                etag.as_deref(),
                                cache_directive,
                            );
                            return finish!(Ok(metadata));
                        }
                    }
                }
            }
            Err(error) if error.is_not_found() && !allow_direct_fallback => {
                return finish!(Err(error));
            }
            Err(error) if error.is_not_found() => {}
            Err(error)
                if allow_direct_fallback && Self::npm_proxy_can_fallback_to_direct(&error) => {}
            Err(error) => return finish!(Err(error)),
        }

        if !allow_direct_fallback {
            return finish!(Err(LpmError::Registry(format!(
                "configured registry returned no usable release-time metadata for '{name}'"
            ))));
        }

        crate::timing::record_rpc(rpc_start.elapsed());
        Ok(Arc::unwrap_or_clone(
            self.get_npm_release_times_direct_full_once_with_strategy(
                name,
                true,
                None,
                None,
                PublicNpmAccess::ANONYMOUS,
            )
            .await?
            .metadata,
        ))
    }

    async fn get_npm_release_times_direct_full_inner_with_timings(
        &self,
        name: &str,
        use_cache: bool,
        expected_modified: Option<&str>,
        suffix_hint: Option<ReleaseTimeSuffixHint<'_>>,
    ) -> Result<TimedReleaseTimeMetadata, LpmError> {
        self.get_npm_release_times_direct_full_inner_with_strategy(
            name,
            use_cache,
            expected_modified,
            suffix_hint.map(SuffixRangeStrategy::FromAbbreviated),
        )
        .await
    }

    pub(super) async fn get_npm_release_times_direct_full_inner_with_strategy(
        &self,
        name: &str,
        use_cache: bool,
        expected_modified: Option<&str>,
        suffix_strategy: Option<SuffixRangeStrategy<'_>>,
    ) -> Result<TimedReleaseTimeMetadata, LpmError> {
        self.with_npm_install_auth_fallback(
            name,
            PublicNpmAccess::ANONYMOUS,
            |access| async move {
                self.get_npm_release_times_direct_full_once_with_strategy(
                    name,
                    use_cache,
                    expected_modified,
                    suffix_strategy,
                    access,
                )
                .await
            },
            |error| self.is_npm_private_auth_error(error),
            |orig, retry, source| match orig {
                Some(orig) => Self::annotate_npm_fallback_rejection(orig, retry, source),
                None => Self::annotate_npm_fallback_error(retry, source),
            },
        )
        .await
    }

    async fn get_npm_release_times_direct_full_once_with_strategy(
        &self,
        name: &str,
        use_cache: bool,
        expected_modified: Option<&str>,
        suffix_strategy: Option<SuffixRangeStrategy<'_>>,
        access: PublicNpmAccess<'_>,
    ) -> Result<TimedReleaseTimeMetadata, LpmError> {
        crate::timing::record_metadata_request(name);
        let cache_key = self.npm_access_cache_key("npm-direct-release-times", name, access);
        let memory_cache_key = self.direct_metadata_memory_cache_key(&cache_key);
        let mut timings = PackageMetadataFetchTimings::default();
        let memory_read_start = std::time::Instant::now();
        let mut modified_skew_detected = false;
        if use_cache && let Some(cached) = self.read_release_time_memory_cache(&memory_cache_key) {
            if Self::release_times_match_expected_modified(&cached, expected_modified) {
                timings.cache_read_ms = memory_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                return Ok(TimedReleaseTimeMetadata {
                    metadata: cached,
                    timings,
                });
            }
            modified_skew_detected = true;
        }
        if use_cache {
            let cache_read_start = std::time::Instant::now();
            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&cache_key)
                .await
                && cached.value.matches_package(name)
            {
                if Self::release_times_match_expected_modified(&cached.value, expected_modified) {
                    timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                    timings.cache_hit = true;
                    crate::timing::record_metadata_cache_hit();
                    let metadata = Arc::new(cached.value);
                    self.remember_release_times_for_command(
                        &memory_cache_key,
                        Arc::clone(&metadata),
                        cached.remaining_freshness,
                    );
                    return Ok(TimedReleaseTimeMetadata { metadata, timings });
                }
                modified_skew_detected = true;
            }
            let full_cache_key = self.npm_access_cache_key("npm-direct-full", name, access);
            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&full_cache_key)
                .await
                && cached.value.matches_package(name)
                && !cached.value.time.is_empty()
                && Self::release_times_match_expected_modified(&cached.value, expected_modified)
            {
                timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                let metadata = Arc::new(cached.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    cached.remaining_freshness,
                );
                return Ok(TimedReleaseTimeMetadata { metadata, timings });
            }
            // Past publish timestamps are immutable: when the freshly validated
            // abbreviated packument reports the exact same `modified` timestamp
            // as an expired release-time cache entry, no new versions were
            // published and we can skip re-fetching the multi-MB full packument.
            if !modified_skew_detected
                && let Some(expected_mod) = expected_modified
                && let Some(stale) = self
                    .read_stale_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&cache_key)
                    .await
                && stale.value.matches_package(name)
                && !stale.value.time.is_empty()
                && stale.value.time.get("modified").map(String::as_str) == Some(expected_mod)
            {
                timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                let allowed_ttl = stale
                    .remaining_freshness
                    .min(super::cache::METADATA_CACHE_TTL);
                let fresh_for = self.refresh_metadata_cache_freshness_async(
                    &cache_key,
                    allowed_ttl,
                    super::cache::CacheRefresh::Unvalidated,
                );
                let metadata = Arc::new(stale.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    fresh_for,
                );
                return Ok(TimedReleaseTimeMetadata { metadata, timings });
            }
            timings.cache_read_ms = cache_read_start.elapsed().as_millis();
        }
        crate::timing::record_metadata_cache_miss();

        let _flight = metadata_fetch_flight_guard(&memory_cache_key).await;
        if use_cache
            && let Some(cached) = self.read_release_time_memory_cache(&memory_cache_key)
            && Self::release_times_match_expected_modified(&cached, expected_modified)
        {
            timings.cache_hit = true;
            return Ok(TimedReleaseTimeMetadata {
                metadata: cached,
                timings,
            });
        }
        if use_cache {
            let coalesced_read_start = std::time::Instant::now();
            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&cache_key)
                .await
                && cached.value.matches_package(name)
                && Self::release_times_match_expected_modified(&cached.value, expected_modified)
            {
                timings.cache_read_ms = timings
                    .cache_read_ms
                    .saturating_add(coalesced_read_start.elapsed().as_millis());
                timings.cache_hit = true;
                let metadata = Arc::new(cached.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    cached.remaining_freshness,
                );
                return Ok(TimedReleaseTimeMetadata { metadata, timings });
            }
            timings.cache_read_ms = timings
                .cache_read_ms
                .saturating_add(coalesced_read_start.elapsed().as_millis());
        }

        let validator_start = std::time::Instant::now();
        let cache_validator = if use_cache && !modified_skew_detected {
            self.read_cache_validator_async(&cache_key).await
        } else {
            None
        };
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let npm_url = npm_packument_url(&self.npm_registry_url, name);
        let lane = self.http.next_policy_lane();

        // Fast path for public npm age-only hydration: npm's CDN honours suffix
        // Range requests (`206 Partial Content`, un-encoded) and places `"time"`
        // near the end of multi-MB packuments, turning ~1.1 s gzip transfers
        // into ~35 ms tail reads. Any mismatch or non-206 falls back cleanly.
        let mut full_response_override: Option<MetadataResponse<'_>> = None;
        if let Some(strategy) = suffix_strategy
            && let Some((first_range_bytes, wider_range_bytes)) = strategy.range_bytes()
        {
            let mut wider_range_bytes = wider_range_bytes
                .iter()
                .copied()
                .filter(|wider| *wider > first_range_bytes);
            let mut next_range_bytes = Some(first_range_bytes);
            while let Some(range_bytes) = next_range_bytes.take() {
                let suffix_req = self
                    .http
                    .for_policy_metadata_url_lane(&npm_url, lane)
                    .await?
                    .get(&npm_url)
                    .header("Accept", "application/json")
                    .header(reqwest::header::ACCEPT_ENCODING, "identity")
                    .header(reqwest::header::RANGE, format!("bytes=-{range_bytes}"));
                let suffix_req = apply_npmrc_auth(suffix_req, &npm_url, access.auth())?;
                let suffix_req = Self::apply_cached_etag(suffix_req, cache_validator.as_ref());
                let suffix_http_start = std::time::Instant::now();
                match self
                    .send_policy_metadata_request_on_lane(suffix_req, lane, access.auth())
                    .await
                {
                    Ok(resp) if use_cache && resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(suffix_http_start.elapsed().as_millis());
                        timings.not_modified = true;
                        let cache_304_start = std::time::Instant::now();
                        if let Some(cached) = self
                            .cached_metadata_after_304_as::<ReleaseTimeMetadata, _>(
                                &cache_key,
                                &resp,
                                cache_validator.as_ref(),
                                |metadata| {
                                    metadata.matches_package(name)
                                        && Self::release_times_match_expected_modified(
                                            metadata,
                                            expected_modified,
                                        )
                                },
                            )
                            .await
                        {
                            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                            let metadata = Arc::new(cached.value);
                            self.remember_release_times_for_command(
                                &memory_cache_key,
                                Arc::clone(&metadata),
                                cached.remaining_freshness,
                            );
                            return finish!(Ok(TimedReleaseTimeMetadata { metadata, timings }));
                        }
                        timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                    }
                    Ok(resp) if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT => {
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(suffix_http_start.elapsed().as_millis());
                        let etag = Self::response_etag(&resp);
                        let cache_directive = Self::metadata_cache_directive(resp.headers());
                        let parsed_range = resp
                            .headers()
                            .get(reqwest::header::CONTENT_RANGE)
                            .and_then(|v| v.to_str().ok())
                            .and_then(super::release_time_stream::parse_suffix_content_range);
                        if let Some((start, end, _total)) = parsed_range {
                            let expected_len = end.saturating_sub(start).saturating_add(1);
                            let body_cap = range_bytes.saturating_add(4096);
                            if expected_len <= body_cap as u64 {
                                let body_start = std::time::Instant::now();
                                if let Ok(suffix_bytes) = super::body::read_capped_body(
                                    resp.into_response(),
                                    body_cap,
                                    &format!("get_npm_release_times_suffix {name}"),
                                )
                                .await
                                {
                                    timings.body_read_ms = timings
                                        .body_read_ms
                                        .saturating_add(body_start.elapsed().as_millis());
                                    timings.body_bytes = timings
                                        .body_bytes
                                        .saturating_add(suffix_bytes.len() as u64);
                                    if suffix_bytes.len() as u64 == expected_len {
                                        let parse_start = std::time::Instant::now();
                                        let extracted = super::release_time_stream::verified_time_map_from_packument_suffix(
                                            &suffix_bytes,
                                            start == 0,
                                            strategy.expected_modified(),
                                        )
                                        .filter(|time| {
                                            (strategy.settled_by_any_verified_map()
                                                || super::release_time_stream::time_map_lists(
                                                    time,
                                                    strategy.required_versions(),
                                                ))
                                                && (start != 0
                                                    || super::release_time_stream::whole_packument_names(
                                                        &suffix_bytes,
                                                        name,
                                                    ))
                                        });
                                        timings.json_decode_ms = timings
                                            .json_decode_ms
                                            .saturating_add(parse_start.elapsed().as_millis());
                                        if let Some(time) = extracted {
                                            let metadata = ReleaseTimeMetadata {
                                                name: Some(name.to_string()),
                                                time,
                                                versions: None,
                                            };
                                            let cache_write_start = std::time::Instant::now();
                                            let metadata =
                                                if strategy.writes_answer_before_returning() {
                                                    match self
                                                        .write_metadata_cache_entry_on_disk_async(
                                                            &cache_key,
                                                            metadata,
                                                            etag.as_deref(),
                                                            cache_directive,
                                                        )
                                                        .await
                                                    {
                                                        Ok((metadata, _written)) => metadata,
                                                        Err(error) => return finish!(Err(error)),
                                                    }
                                                } else {
                                                    self.write_metadata_cache_with_directive(
                                                        &cache_key,
                                                        &metadata,
                                                        etag.as_deref(),
                                                        cache_directive,
                                                    );
                                                    metadata
                                                };
                                            timings.cache_write_dispatch_ms =
                                                cache_write_start.elapsed().as_millis();
                                            let metadata = Arc::new(metadata);
                                            self.remember_release_times_for_command(
                                                &memory_cache_key,
                                                Arc::clone(&metadata),
                                                cache_directive
                                                    .local_freshness()
                                                    .unwrap_or_default(),
                                            );
                                            return finish!(Ok(TimedReleaseTimeMetadata {
                                                metadata,
                                                timings,
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                        if parsed_range.is_some_and(|(start, _, _)| start > 0)
                            && let Some(wider) = wider_range_bytes.next()
                        {
                            next_range_bytes = Some(wider);
                            continue;
                        }
                        tracing::debug!(
                            package = name,
                            range_bytes,
                            "suffix 206 release-time response did not verify cleanly; falling back to full packument"
                        );
                    }
                    Ok(resp) if resp.status() == reqwest::StatusCode::OK => {
                        // Server ignored Range and returned the full packument —
                        // consume it directly with zero extra round trip.
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(suffix_http_start.elapsed().as_millis());
                        full_response_override = Some(resp);
                    }
                    Ok(_) => {
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(suffix_http_start.elapsed().as_millis());
                    }
                    Err(LpmError::RegistryHttp(ref ans)) if ans.status == 416 => {
                        timings.http_ms = timings
                            .http_ms
                            .saturating_add(suffix_http_start.elapsed().as_millis());
                        tracing::debug!(
                            package = name,
                            range_bytes,
                            "registry returned 416 for suffix release-time range; falling back to full packument"
                        );
                    }
                    Err(err) => return finish!(Err(err)),
                }
            }
        }

        let mut response = if let Some(resp) = full_response_override {
            resp
        } else if suffix_strategy.is_some_and(|strategy| !strategy.requests_whole_document()) {
            return finish!(Err(LpmError::Registry(format!(
                "no packument suffix held the release times of '{name}'"
            ))));
        } else {
            let req = self
                .http
                .for_policy_metadata_url_lane(&npm_url, lane)
                .await?
                .get(&npm_url)
                .header("Accept", "application/json");
            let req = apply_npmrc_auth(req, &npm_url, access.auth())?;
            let req = Self::apply_cached_etag(req, cache_validator.as_ref());
            let http_start = std::time::Instant::now();
            match self
                .send_policy_metadata_request_on_lane(req, lane, access.auth())
                .await
            {
                Ok(response) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(http_start.elapsed().as_millis());
                    response
                }
                Err(err) => return finish!(Err(err)),
            }
        };
        if use_cache && response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304_as::<ReleaseTimeMetadata, _>(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| {
                        metadata.matches_package(name)
                            && Self::release_times_match_expected_modified(
                                metadata,
                                expected_modified,
                            )
                    },
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                let metadata = Arc::new(cached.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    cached.remaining_freshness,
                );
                return finish!(Ok(TimedReleaseTimeMetadata { metadata, timings }));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            let retry_http_start = std::time::Instant::now();
            let retry_req = self
                .http
                .for_policy_metadata_url_lane(&npm_url, lane)
                .await?
                .get(&npm_url)
                .header("Accept", "application/json");
            let retry_req = apply_npmrc_auth(retry_req, &npm_url, access.auth())?;
            response = match self
                .send_policy_metadata_request_on_lane(retry_req, lane, access.auth())
                .await
            {
                Ok(response) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(retry_http_start.elapsed().as_millis());
                    response
                }
                Err(err) => return finish!(Err(err)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (metadata, body_timings) =
            match super::release_time_stream::parse_streaming_release_time_metadata_with_timing(
                response,
                MAX_METADATA_BYTES,
                &format!("get_npm_release_times_direct_full {name}"),
            )
            .await
            {
                Ok(parsed) => parsed,
                Err(err) => return finish!(Err(err)),
            };
        timings.body_read_ms = timings
            .body_read_ms
            .saturating_add(body_timings.body_read_ms);
        timings.json_decode_ms = timings
            .json_decode_ms
            .saturating_add(body_timings.json_parse_ms);
        timings.body_bytes = timings.body_bytes.saturating_add(body_timings.body_bytes);
        let metadata = match Self::validate_full_packument_release_time_metadata(name, metadata) {
            Ok(metadata) => metadata,
            Err(err) => return finish!(Err(err)),
        };
        let cache_write_start = std::time::Instant::now();
        let (metadata, _written) = match self
            .write_metadata_cache_entry_arc_async(
                &cache_key,
                Arc::new(metadata),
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
        self.remember_release_times_for_command(
            &memory_cache_key,
            Arc::clone(&metadata),
            cache_directive.local_freshness().unwrap_or_default(),
        );
        finish!(Ok(TimedReleaseTimeMetadata { metadata, timings }))
    }

    pub fn get_npm_release_times_from_full<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<ReleaseTimeMetadata, LpmError>> {
        self.get_npm_release_times_from_full_for_modified(base_url, name, auth, None)
    }

    pub fn get_npm_release_times_from_full_for_modified<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
        expected_modified: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<ReleaseTimeMetadata, LpmError>> {
        Box::pin(async move {
            if auth.is_none()
                && self.is_npm_registry(base_url)
                && self.is_strict_default_npm_registry_url(base_url)
            {
                return self
                    .get_npm_release_times_direct_full_inner_with_timings(
                        name,
                        true,
                        expected_modified,
                        None,
                    )
                    .await
                    .map(|timed| Arc::unwrap_or_clone(timed.metadata));
            }
            crate::timing::record_metadata_request(name);
            let destination = RequestDestination::parse(&npm_packument_url(base_url, name))?;
            let url = destination.as_str();
            let principal =
                principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination));
            let cache_key = format!("npm-release-times:{principal}:{url}");
            let memory_cache_key = format!("custom:{cache_key}");
            let mut modified_skew_detected = false;

            if let Some(cached) = self.read_release_time_memory_cache(&memory_cache_key) {
                if Self::release_times_match_expected_modified(&cached, expected_modified) {
                    crate::timing::record_metadata_cache_hit();
                    return Ok(Arc::unwrap_or_clone(cached));
                }
                modified_skew_detected = true;
            }

            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&cache_key)
                .await
                && cached.value.matches_package(name)
            {
                if Self::release_times_match_expected_modified(&cached.value, expected_modified) {
                    crate::timing::record_metadata_cache_hit();
                    let metadata = Arc::new(cached.value);
                    self.remember_release_times_for_command(
                        &memory_cache_key,
                        Arc::clone(&metadata),
                        cached.remaining_freshness,
                    );
                    return Ok(Arc::unwrap_or_clone(metadata));
                }
                modified_skew_detected = true;
            }
            let full_cache_key = format!("npm-full:{principal}:{url}");
            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&full_cache_key)
                .await
                && cached.value.matches_package(name)
                && !cached.value.time.is_empty()
                && Self::release_times_match_expected_modified(&cached.value, expected_modified)
            {
                crate::timing::record_metadata_cache_hit();
                let metadata = Arc::new(cached.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    cached.remaining_freshness,
                );
                return Ok(Arc::unwrap_or_clone(metadata));
            }
            crate::timing::record_metadata_cache_miss();

            let _flight = metadata_fetch_flight_guard(&memory_cache_key).await;
            if let Some(cached) = self.read_release_time_memory_cache(&memory_cache_key)
                && Self::release_times_match_expected_modified(&cached, expected_modified)
            {
                return Ok(Arc::unwrap_or_clone(cached));
            }
            if let Some(cached) = self
                .read_metadata_cache_entry_as_async::<ReleaseTimeMetadata>(&cache_key)
                .await
                && cached.value.matches_package(name)
                && Self::release_times_match_expected_modified(&cached.value, expected_modified)
            {
                let metadata = Arc::new(cached.value);
                self.remember_release_times_for_command(
                    &memory_cache_key,
                    Arc::clone(&metadata),
                    cached.remaining_freshness,
                );
                return Ok(Arc::unwrap_or_clone(metadata));
            }

            let cache_validator = if !modified_skew_detected {
                self.read_cache_validator_async(&cache_key).await
            } else {
                None
            };
            let rpc_start = std::time::Instant::now();
            macro_rules! finish {
                ($expr:expr) => {{
                    let r = $expr;
                    crate::timing::record_rpc(rpc_start.elapsed());
                    r
                }};
            }

            let request = Self::build_direct_get_request(
                &destination,
                "application/json",
                auth,
                cache_validator.as_ref(),
            )?;
            let mut response = match self
                .send_metadata_request_with_npmrc_auth(request, auth)
                .await
            {
                Ok(response) => response,
                Err(err) => return finish!(Err(err)),
            };
            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(cached) = self
                    .cached_metadata_after_304_as::<ReleaseTimeMetadata, _>(
                        &cache_key,
                        &response,
                        cache_validator.as_ref(),
                        |metadata| {
                            metadata.matches_package(name)
                                && Self::release_times_match_expected_modified(
                                    metadata,
                                    expected_modified,
                                )
                        },
                    )
                    .await
                {
                    let metadata = Arc::new(cached.value);
                    self.remember_release_times_for_command(
                        &memory_cache_key,
                        Arc::clone(&metadata),
                        cached.remaining_freshness,
                    );
                    return finish!(Ok(Arc::unwrap_or_clone(metadata)));
                }
                let request =
                    Self::build_direct_get_request(&destination, "application/json", auth, None)?;
                response = match self
                    .send_metadata_request_with_npmrc_auth(request, auth)
                    .await
                {
                    Ok(response) => response,
                    Err(err) => return finish!(Err(err)),
                };
            }
            let etag = Self::response_etag(&response);
            let cache_directive = Self::metadata_cache_directive(response.headers());
            let (metadata, _) =
                match super::release_time_stream::parse_streaming_release_time_metadata_with_timing(
                    response,
                    MAX_METADATA_BYTES,
                    &format!(
                        "get_npm_release_times_from_full {name} @ {}",
                        super::config::safe_url_for_diagnostic(base_url)
                    ),
                )
                .await
                {
                    Ok(parsed) => parsed,
                    Err(err) => return finish!(Err(err)),
                };
            let metadata = match Self::validate_full_packument_release_time_metadata(name, metadata)
            {
                Ok(metadata) => metadata,
                Err(err) => return finish!(Err(err)),
            };
            self.write_metadata_cache_with_directive(
                &cache_key,
                &metadata,
                etag.as_deref(),
                cache_directive,
            );
            let metadata = Arc::new(metadata);
            self.remember_release_times_for_command(
                &memory_cache_key,
                Arc::clone(&metadata),
                cache_directive.local_freshness().unwrap_or_default(),
            );
            finish!(Ok(Arc::unwrap_or_clone(metadata)))
        })
    }

    /// Reuse validated exact-version history for blocked-script enrichment,
    /// falling back to routed metadata when its publication time is unavailable.
    pub fn get_npm_blocked_set_meta_for_version<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<crate::types::BlockedSetPackageMeta>> {
        Box::pin(async move {
            self.get_npm_blocked_set_meta_for_versions(name, &[version], route)
                .await
        })
    }

    /// Enrich requested versions with one shared fallback, preserving validated
    /// selected-cache bindings when other versions require complete metadata.
    pub fn get_npm_blocked_set_meta_for_versions<'fut>(
        &'fut self,
        name: &'fut str,
        versions: &'fut [&'fut str],
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<crate::types::BlockedSetPackageMeta>> {
        Box::pin(async move {
            #[derive(serde::Serialize, serde::Deserialize)]
            struct CachedBlockedSetVersionEntry {
                source_content_id: u128,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                time: Option<String>,
                #[serde(default, skip_serializing_if = "Option::is_none")]
                version_meta: Option<crate::types::BlockedSetVersionMeta>,
            }

            struct VersionLookupPaths {
                version: String,
                selected_history: Option<std::path::PathBuf>,
                blocked_sidecar: Option<std::path::PathBuf>,
                direct_version: Option<std::path::PathBuf>,
            }

            struct LocalLookupOutcome {
                source_content_id: Option<u128>,
                result: crate::types::BlockedSetPackageMeta,
                missing: Vec<String>,
                missing_times: Vec<String>,
                cache_hit_count: usize,
                release_times_cache_hit: Option<(ReleaseTimeMetadata, std::time::Duration)>,
                /// Cached publish times of the versions the registry must answer.
                missing_version_times: HashMap<String, String>,
                sidecars_to_backfill: Vec<String>,
            }

            let mut unique_versions: Vec<&str> = Vec::with_capacity(versions.len());
            for &version in versions {
                if !unique_versions.contains(&version) {
                    unique_versions.push(version);
                }
            }
            if unique_versions.is_empty() {
                return None;
            }

            let access = match self.public_npm_access(&route) {
                Some(access) => Some(
                    self.effective_npm_access_for_cached_read(name, access)
                        .await,
                ),
                None => None,
            };
            let source_cache_key = match (&route, access) {
                (_, Some(access)) => Some(self.npm_direct_metadata_cache_key(name, access)),
                (crate::UpstreamRoute::LpmWorker, None) => {
                    self.npm_worker_metadata_cache_key(name).ok()
                }
                (_, None) => None,
            };
            let release_times_cache_key =
                access.map(|acc| self.npm_access_cache_key("npm-direct-release-times", name, acc));
            let release_times_memory_key = release_times_cache_key
                .as_deref()
                .map(|key| self.direct_metadata_memory_cache_key(key));
            let memory_release_times = release_times_memory_key
                .as_deref()
                .and_then(|key| self.read_release_time_memory_cache(key));

            let source_cache_path = source_cache_key
                .as_deref()
                .and_then(|key| self.cache_path(key));
            let release_times_cache_path = if memory_release_times.is_none() {
                release_times_cache_key
                    .as_deref()
                    .and_then(|key| self.cache_path(key))
            } else {
                None
            };
            let full_cache_path = if memory_release_times.is_none() {
                access.and_then(|acc| {
                    self.cache_path(&self.npm_access_cache_key("npm-direct-full", name, acc))
                })
            } else {
                None
            };
            let version_paths: Vec<VersionLookupPaths> = unique_versions
                .iter()
                .map(|&version| VersionLookupPaths {
                    version: version.to_owned(),
                    selected_history: access.and_then(|access| {
                        self.cache_path(&self.npm_selected_history_cache_key(name, version, access))
                    }),
                    blocked_sidecar: source_cache_key.as_deref().and_then(|source_key| {
                        self.cache_path(&format!("npm-blocked-v1:{source_key}:{version}"))
                    }),
                    direct_version: access.and_then(|access| {
                        self.cache_path(
                            &self.npm_direct_version_metadata_cache_key(name, version, access),
                        )
                    }),
                })
                .collect();

            let pkg_name_owned = name.to_owned();
            let force_revalidate = self.force_revalidate_metadata;
            let outcome = tokio::task::spawn_blocking(move || {
                let mut result = crate::types::BlockedSetPackageMeta {
                    time: HashMap::with_capacity(version_paths.len()),
                    versions: HashMap::with_capacity(version_paths.len()),
                };
                let mut missing = Vec::new();
                let mut missing_times = Vec::new();
                let mut cache_hit_count = 0usize;
                let mut sidecars_to_backfill = Vec::new();

                let source_content_id = (!force_revalidate)
                    .then(|| {
                        source_cache_path.as_deref().and_then(|path| {
                            let opened = super::cache::open_metadata_cache_entry(path)?;
                            super::cache::remaining_cache_freshness(opened.modified)?;
                            Some(opened.header.content_id)
                        })
                    })
                    .flatten();

                for vp in version_paths {
                    let version = vp.version;
                    if force_revalidate {
                        missing.push(version);
                        continue;
                    }
                    if let Some(path) = vp.selected_history.as_deref()
                        && let Some(entry) =
                            Self::read_metadata_cache_path_entry_as::<PackageMetadata>(path)
                        && package_metadata_matches_version_doc(
                            &pkg_name_owned,
                            &version,
                            &entry.value,
                        )
                        && entry.value.time.contains_key(&version)
                    {
                        let mut metadata = entry.value;
                        if let Some(manifest) = metadata.versions.remove(&version) {
                            cache_hit_count += 1;
                            if let Some(time) = metadata.time.remove(&version) {
                                result.time.insert(version.clone(), time);
                            }
                            result.versions.insert(
                                version,
                                crate::types::BlockedSetVersionMeta {
                                    behavioral_tags: manifest.behavioral_tags,
                                    dist: manifest.dist.map(Into::into),
                                },
                            );
                            continue;
                        }
                    }
                    // A sidecar is derived from the source packument it names, so it
                    // stays current for as long as that fresh packument does, whatever
                    // its own expiry.
                    if let (Some(content_id), Some(path)) =
                        (source_content_id, vp.blocked_sidecar.as_deref())
                        && let Some((sidecar, _, _)) = Self::read_stale_metadata_cache_path_as::<
                            CachedBlockedSetVersionEntry,
                        >(path)
                        && sidecar.source_content_id == content_id
                    {
                        cache_hit_count += 1;
                        if let Some(time) = sidecar.time {
                            result.time.insert(version.clone(), time);
                        } else if sidecar.version_meta.is_some() {
                            missing_times.push(version.clone());
                        }
                        if let Some(version_meta) = sidecar.version_meta {
                            result.versions.insert(version, version_meta);
                        }
                        continue;
                    }
                    if let Some(path) = vp.direct_version.as_deref()
                        && let Some(entry) =
                            Self::read_metadata_cache_path_entry_as::<PackageMetadata>(path)
                        && package_metadata_matches_version_doc(
                            &pkg_name_owned,
                            &version,
                            &entry.value,
                        )
                    {
                        let mut metadata = entry.value;
                        if let Some(manifest) = metadata.versions.remove(&version) {
                            cache_hit_count += 1;
                            if let Some(time) = metadata.time.remove(&version) {
                                result.time.insert(version.clone(), time);
                            } else {
                                missing_times.push(version.clone());
                            }
                            result.versions.insert(
                                version,
                                crate::types::BlockedSetVersionMeta {
                                    behavioral_tags: manifest.behavioral_tags,
                                    dist: manifest.dist.map(Into::into),
                                },
                            );
                            continue;
                        }
                    }
                    missing.push(version);
                }

                let mut release_times_cache_hit = None;
                let mut missing_version_times = HashMap::new();
                let times_for_missing =
                    |time: &HashMap<String, String>| -> HashMap<String, String> {
                        missing
                            .iter()
                            .filter_map(|version| {
                                time.get(version)
                                    .map(|published| (version.clone(), published.clone()))
                            })
                            .collect()
                    };
                if !missing_times.is_empty() || !missing.is_empty() {
                    if let Some(rt) = memory_release_times {
                        missing_times.retain(|version| {
                            if let Some(time) = rt.time.get(version) {
                                result.time.insert(version.clone(), time.clone());
                                sidecars_to_backfill.push(version.clone());
                                false
                            } else {
                                true
                            }
                        });
                        missing_version_times = times_for_missing(&rt.time);
                    } else {
                        // A version's publish time never changes, so an expired map
                        // that lists it still gives it, and the report decides nothing
                        // from it. Dist and behavioral tags can be reclassified, so the
                        // records above stay fresh-only.
                        let disk_rt = release_times_cache_path
                            .as_deref()
                            .and_then(|path| {
                                Self::read_metadata_cache_path_entry_of_any_age_as::<
                                    ReleaseTimeMetadata,
                                >(path)
                            })
                            .filter(|entry| entry.value.matches_package(&pkg_name_owned))
                            .or_else(|| {
                                full_cache_path
                                    .as_deref()
                                    .and_then(|path| {
                                        Self::read_metadata_cache_path_entry_of_any_age_as::<
                                            ReleaseTimeMetadata,
                                        >(path)
                                    })
                                    .filter(|entry| {
                                        entry.value.matches_package(&pkg_name_owned)
                                            && !entry.value.time.is_empty()
                                    })
                            });
                        if let Some(entry) = disk_rt {
                            missing_times.retain(|version| {
                                if let Some(time) = entry.value.time.get(version) {
                                    result.time.insert(version.clone(), time.clone());
                                    sidecars_to_backfill.push(version.clone());
                                    false
                                } else {
                                    true
                                }
                            });
                            missing_version_times = times_for_missing(&entry.value.time);
                            release_times_cache_hit =
                                Some((entry.value, entry.remaining_freshness));
                        }
                    }
                }

                LocalLookupOutcome {
                    source_content_id,
                    result,
                    missing,
                    missing_times,
                    cache_hit_count,
                    release_times_cache_hit,
                    missing_version_times,
                    sidecars_to_backfill,
                }
            })
            .await
            .ok()?;

            for _ in 0..outcome.cache_hit_count {
                crate::timing::record_metadata_request(name);
                crate::timing::record_metadata_cache_hit();
            }
            if let (Some(memory_key), Some((rt, fresh_for))) = (
                release_times_memory_key.as_deref(),
                outcome.release_times_cache_hit,
            ) {
                self.remember_release_times_for_command(memory_key, Arc::new(rt), fresh_for);
            }

            let mut result = outcome.result;
            let mut source_content_id = outcome.source_content_id;
            let mut missing_times: std::collections::HashSet<String> =
                outcome.missing_times.into_iter().collect();
            let mut sidecars_to_backfill = outcome.sidecars_to_backfill;

            if !outcome.missing.is_empty()
                && let Some(mut fallback) = self.get_npm_blocked_set_meta(name, route.clone()).await
            {
                if source_content_id.is_none()
                    && let Some(key) = source_cache_key.as_deref()
                {
                    source_content_id = self.read_fresh_metadata_cache_content_id(key).await;
                }
                for version in outcome.missing {
                    let manifest = fallback.versions.remove(&version);
                    let time = fallback.time.remove(&version);
                    if let (Some(source_key), Some(content_id)) =
                        (source_cache_key.as_deref(), source_content_id)
                    {
                        let entry = CachedBlockedSetVersionEntry {
                            source_content_id: content_id,
                            time: time.clone(),
                            version_meta: manifest.clone(),
                        };
                        self.write_metadata_cache_entry(
                            &format!("npm-blocked-v1:{source_key}:{version}"),
                            &entry,
                            None,
                            MetadataCacheDirective::Unspecified,
                        );
                    }
                    if let Some(manifest) = manifest {
                        result.versions.insert(version.clone(), manifest);
                        if let Some(time) = time {
                            result.time.insert(version, time);
                        } else {
                            missing_times.insert(version);
                        }
                    }
                }
            }

            missing_times.retain(|version| match outcome.missing_version_times.get(version) {
                Some(published) => {
                    result.time.insert(version.clone(), published.clone());
                    sidecars_to_backfill.push(version.clone());
                    false
                }
                None => true,
            });
            if !missing_times.is_empty() {
                let fetched_release_times = if route == crate::UpstreamRoute::NpmDirect {
                    let expected_modified = source_cache_key
                        .as_deref()
                        .map(|key| self.direct_metadata_memory_cache_key(key))
                        .and_then(|memory_key| self.read_metadata_memory_cache_arc(&memory_key))
                        .and_then(|meta| meta.modified.clone());
                    let required_versions: Vec<&str> =
                        missing_times.iter().map(String::as_str).collect();
                    self.get_npm_release_times_direct_full_inner_with_strategy(
                        name,
                        true,
                        expected_modified.as_deref(),
                        Some(SuffixRangeStrategy::ForRequestedVersions {
                            expected_modified: expected_modified.as_deref(),
                            required_versions: &required_versions,
                            range_bytes: super::release_time_stream::SUFFIX_RANGE_MAX_BYTES,
                        }),
                    )
                    .await
                    .ok()
                    .map(|timed| timed.metadata)
                } else {
                    self.get_npm_release_times_routed_full(name, route)
                        .await
                        .ok()
                        .map(Arc::new)
                };
                if let Some(release_times) = fetched_release_times {
                    for version in missing_times {
                        if let Some(time) = release_times.time.get(&version) {
                            result.time.insert(version.clone(), time.clone());
                            sidecars_to_backfill.push(version);
                        }
                    }
                }
            }

            if let (Some(source_key), Some(content_id)) =
                (source_cache_key.as_deref(), source_content_id)
            {
                for version in sidecars_to_backfill {
                    if let Some(version_meta) = result.versions.get(&version) {
                        let entry = CachedBlockedSetVersionEntry {
                            source_content_id: content_id,
                            time: result.time.get(&version).cloned(),
                            version_meta: Some(version_meta.clone()),
                        };
                        self.write_metadata_cache_entry(
                            &format!("npm-blocked-v1:{source_key}:{version}"),
                            &entry,
                            None,
                            MetadataCacheDirective::Unspecified,
                        );
                    }
                }
            }

            (!result.versions.is_empty()).then_some(result)
        })
    }

    /// Fetch only the fields required for install-time blocked-set metadata
    /// capture: `time[version]` (→ `published_at`) and
    /// `versions[v]._behavioralTags` (→ `behavioral_tags{,_hash}`).
    ///
    /// **On cache hit** the registry blob is deserialized into the minimal
    /// [`BlockedSetPackageMeta`] struct, skipping allocation of all other
    /// `VersionMetadata` fields (deps, devDeps, readme, etc.). For a 51-package
    /// install this eliminates ~90% of the rmp_serde string allocations that
    /// [`get_npm_metadata_routed`] would otherwise produce.
    ///
    /// **On cache miss** this falls back to [`get_npm_metadata_routed`] (full
    /// fetch + cache write), then projects the result down to the minimal type
    /// without a second deserialization pass.
    ///
    /// **Custom routes** to other registries use a principal-fingerprint cache
    /// key that is computed inside [`get_npm_metadata_from`] and is not
    /// reproducible here — those routes skip the fast path and go straight to
    /// the full fetch + projection.
    pub fn get_npm_blocked_set_meta<'fut>(
        &'fut self,
        name: &'fut str,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<crate::types::BlockedSetPackageMeta>> {
        Box::pin(async move {
            crate::timing::record_metadata_request(name);
            let cache_key = match (&route, self.public_npm_access(&route)) {
                (_, Some(access)) => {
                    let effective = self
                        .effective_npm_access_for_cached_read(name, access)
                        .await;
                    Some(self.npm_direct_metadata_cache_key(name, effective))
                }
                (crate::UpstreamRoute::LpmWorker, None) => {
                    self.npm_worker_metadata_cache_key(name).ok()
                }
                (_, None) => None,
            };
            if let Some(cache_key) = cache_key
                && let Some((meta, _)) = self
                    .read_fresh_metadata_cache_as_async::<crate::types::BlockedSetPackageMeta>(
                        &cache_key,
                    )
                    .await
            {
                crate::timing::record_metadata_cache_hit();
                tracing::debug!("blocked-set meta cache hit (minimal): {name}");
                return Some(meta);
            }
            crate::timing::record_metadata_cache_miss();

            // Cache miss or custom route: behavioral tags and dist records stay
            // fresh-only even under `--prefer-offline`, while still preserving
            // normal fresh-TTL hits on custom routes and Worker->direct fallback.
            let full = if self.prefer_offline() {
                self.clone_with_config()
                    .with_prefer_offline(false)
                    .get_npm_metadata_routed(name, route)
                    .await
                    .ok()?
            } else {
                self.get_npm_metadata_routed(name, route).await.ok()?
            };
            Some(crate::types::BlockedSetPackageMeta {
                time: full.time,
                versions: full
                    .versions
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            k,
                            crate::types::BlockedSetVersionMeta {
                                behavioral_tags: v.behavioral_tags,
                                dist: v.dist.map(Into::into),
                            },
                        )
                    })
                    .collect(),
            })
        })
    }

    /// Fetch npm-style abbreviated metadata from an arbitrary registry,
    /// optionally attaching origin-scoped auth.
    ///
    /// Generalizes [`Self::get_npm_metadata_direct`] so `.npmrc`-
    /// declared private/internal registries are first-class fetch
    /// targets. The same connection pool is reused (reqwest keys its
    /// pool by origin, so multiple destinations don't multiply TLS
    /// handshakes).
    ///
    /// ## Auth attachment
    ///
    /// When `auth` is `Some`, the request bears `Authorization: Bearer`
    /// or `Authorization: Basic` per the credential's variant. The
    /// caller (`RouteTable::route_for_package`) is responsible for
    /// pairing auth with the right `target`. Defense-in-depth: this
    /// method **re-verifies** that the auth's origin matches the
    /// destination URL's origin via `OriginKey::from_request_url`
    /// before sending, returning `LpmError::Internal` on mismatch
    /// (which should never trigger in correctly-built calls but
    /// hard-fails rather than leaking a token if it does).
    ///
    /// ## Cache key
    ///
    /// `npm:<host>:<name>` — host derived from `base_url`. This
    /// deliberately differs from the bare `npm:<name>` keys used by
    /// `get_npm_metadata_direct` / `get_npm_package_metadata`, which
    /// both serve content from the same npm.org logical source. Custom
    /// registries serve potentially-different content under the same
    /// name, so they must namespace per origin to avoid cross-
    /// contamination.
    ///
    /// ## What this does NOT do
    ///
    /// - HTTP→HTTPS upgrade: custom registry URLs retain their configured
    ///   scheme. The retry transport enforces HTTPS, loopback HTTP, or an
    ///   explicit `--insecure` opt-in before network contact.
    /// - Tier 2 (Worker) fallback: custom registries are by definition
    ///   not the LPM Worker; falling back would leak a private package
    ///   name to a public registry. Cache miss → direct fetch only.
    pub fn get_npm_metadata_from<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_from_inner(base_url, name, auth, MetadataCachePolicy::UseFresh)
                .await
                .map(|result| result.metadata)
        })
    }

    /// Revalidate custom-registry metadata without bypassing the
    /// principal-partitioned cache validator.
    pub fn revalidate_npm_metadata_from_with_timings<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<TimedPackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_from_inner(base_url, name, auth, MetadataCachePolicy::Revalidate)
                .await
        })
    }

    async fn get_npm_metadata_from_inner(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        cache_policy: MetadataCachePolicy,
    ) -> Result<TimedPackageMetadata, LpmError> {
        if self.is_npm_registry(base_url) {
            return self
                .get_npm_metadata_direct_inner(name, cache_policy, PublicNpmAccess::with_auth(auth))
                .await;
        }
        crate::timing::record_metadata_request(name);
        let destination = RequestDestination::parse(&npm_packument_url(base_url, name))?;
        let url = destination.as_str();
        let mut timings = PackageMetadataFetchTimings::default();

        // Cache key namespace: `npm:<auth_fingerprint>:<url>`.
        //
        // Earlier drafts keyed on (host) only, then (host, port), then
        // full URL. Each step closed a real collision class but the
        // last left a worse hole: the cache was **auth-blind**. A
        // successful fetch under credential A populated the cache, and
        // a later fetch for the same URL under credential B (or none)
        // read A's response without proving its own access. For
        // private registries that vary packument content per token
        // that's a direct auth-bypass; even for token-gated registries
        // that serve identical content per token, it still leaks the
        // existence of private versions to other principals on the
        // same machine.
        //
        // Including the auth fingerprint partitions the cache per
        // principal. Identical credentials → identical fingerprint →
        // warm hits across calls. Different credentials → distinct
        // namespaces. `anon` is the canonical no-auth namespace.
        // The fingerprint is a SHA-256 truncation, so debug logs of
        // the cache key never expose raw tokens. Re-issued client certs
        // invalidate cache cleanly even when URL + auth are unchanged.
        let cache_key = format!(
            "npm:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        );
        let memory_cache_key = format!("custom:{cache_key}");

        let memory_read_start = std::time::Instant::now();
        let flight_token = metadata_fetch_flight_token(&memory_cache_key);

        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
        {
            if batch_metadata_entry_matches_name(name, &cached) {
                timings.cache_read_ms = memory_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                return Ok(TimedPackageMetadata {
                    metadata: cached,
                    timings,
                });
            }
            self.forget_metadata_for_command(&memory_cache_key);
        }

        // Tier 1: TTL+magic cache hit.
        let cache_read_start = std::time::Instant::now();
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
        {
            if batch_metadata_entry_matches_name(name, &cached.value) {
                timings.cache_read_ms = cache_read_start.elapsed().as_millis();
                timings.cache_hit = true;
                crate::timing::record_metadata_cache_hit();
                tracing::debug!("metadata cache hit (custom)");
                self.remember_metadata_for_command(
                    &memory_cache_key,
                    &cached.value,
                    cached.remaining_freshness,
                );
                return Ok(TimedPackageMetadata {
                    metadata: cached.value,
                    timings,
                });
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }
        timings.cache_read_ms = cache_read_start.elapsed().as_millis();
        crate::timing::record_metadata_cache_miss();

        let flight = flight_token.lock().await;
        if cache_policy == MetadataCachePolicy::UseFresh
            && let Some(cached) = self.read_metadata_memory_cache(&memory_cache_key)
        {
            if batch_metadata_entry_matches_name(name, &cached) {
                timings.cache_hit = true;
                tracing::debug!("metadata memory cache hit (custom, coalesced)");
                return Ok(TimedPackageMetadata {
                    metadata: cached,
                    timings,
                });
            }
            self.forget_metadata_for_command(&memory_cache_key);
        }
        if flight.should_recheck_disk() {
            let coalesced_read_start = std::time::Instant::now();
            if cache_policy == MetadataCachePolicy::UseFresh
                && let Some(cached) = self
                    .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                    .await
            {
                if batch_metadata_entry_matches_name(name, &cached.value) {
                    timings.cache_read_ms = timings
                        .cache_read_ms
                        .saturating_add(coalesced_read_start.elapsed().as_millis());
                    timings.cache_hit = true;
                    tracing::debug!("metadata cache hit (custom, coalesced)");
                    self.remember_metadata_for_command(
                        &memory_cache_key,
                        &cached.value,
                        cached.remaining_freshness,
                    );
                    return Ok(TimedPackageMetadata {
                        metadata: cached.value,
                        timings,
                    });
                }
                self.invalidate_metadata_cache_key(&cache_key);
            }
            timings.cache_read_ms = timings
                .cache_read_ms
                .saturating_add(coalesced_read_start.elapsed().as_millis());
        }

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        tracing::debug!(registry = %lpm_common::safe_url_origin(base_url), "fetching {name} from custom registry");
        let request = Self::build_direct_get_request(
            &destination,
            "application/vnd.npm.install-v1+json",
            auth,
            cache_validator.as_ref(),
        )?;

        let http_start = std::time::Instant::now();
        let mut response = match self
            .send_metadata_request_with_npmrc_auth(request, auth)
            .await
        {
            Ok(r) => {
                timings.http_ms = http_start.elapsed().as_millis();
                r
            }
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                tracing::debug!("metadata cache revalidated (custom 304)");
                self.remember_metadata_for_command(
                    &memory_cache_key,
                    &cached.value,
                    cached.remaining_freshness,
                );
                return finish!(Ok(TimedPackageMetadata {
                    metadata: cached.value,
                    timings,
                }));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            timings.not_modified = false;
            let request = Self::build_direct_get_request(
                &destination,
                "application/vnd.npm.install-v1+json",
                auth,
                None,
            )?;
            let retry_http_start = std::time::Instant::now();
            response = match self
                .send_metadata_request_with_npmrc_auth(request, auth)
                .await
            {
                Ok(r) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(retry_http_start.elapsed().as_millis());
                    r
                }
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let safe_base_url = super::config::safe_url_for_diagnostic(base_url);
        let (metadata, body_timings) =
            match parse_capped_metadata_with_timing::<preferred::resolver_cache::ResolverMetadata>(
                response,
                &format!("get_npm_metadata_from {name} @ {safe_base_url}"),
            )
            .await
            {
                Ok((m, body_timings)) => (m.0, body_timings),
                Err(e) => return finish!(Err(e)),
            };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "custom npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        timings.body_read_ms = body_timings.body_read_ms;
        timings.json_decode_ms = body_timings.json_parse_ms;
        timings.body_bytes = body_timings.body_bytes;
        let cache_write_start = std::time::Instant::now();
        let (metadata, _written) = match self
            .write_metadata_cache_entry_async(
                &cache_key,
                metadata,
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
        self.remember_metadata_for_command(
            &memory_cache_key,
            &metadata,
            cache_directive.local_freshness().unwrap_or_default(),
        );
        finish!(Ok(TimedPackageMetadata { metadata, timings }))
    }

    /// Fetch a full packument from a configured custom registry.
    pub fn get_npm_metadata_from_full<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_from_full_inner(base_url, name, auth, true)
                .await
        })
    }

    /// Revalidate a full packument from a configured custom registry.
    pub fn revalidate_npm_metadata_from_full<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<PackageMetadata, LpmError>> {
        Box::pin(async move {
            self.get_npm_metadata_from_full_inner(base_url, name, auth, false)
                .await
        })
    }

    /// Revalidate a full packument from a configured custom registry with cache timings.
    pub fn revalidate_npm_metadata_from_full_with_timings<'fut>(
        &'fut self,
        base_url: &'fut str,
        name: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<FullPackageMetadataOutcome, LpmError>> {
        Box::pin(async move {
            self.revalidate_npm_metadata_from_full_display_inner(base_url, name, auth)
                .await
        })
    }

    async fn revalidate_npm_metadata_from_full_display_inner(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<FullPackageMetadataOutcome, LpmError> {
        if self.is_npm_registry(base_url) {
            return self
                .revalidate_npm_metadata_direct_full_inner(name, PublicNpmAccess::with_auth(auth))
                .await;
        }
        crate::timing::record_metadata_request(name);
        let destination = RequestDestination::parse(&npm_packument_url(base_url, name))?;
        let url = destination.as_str();
        let cache_key = format!(
            "npm-full-display:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        );
        let mut timings = PackageMetadataFetchTimings::default();
        crate::timing::record_metadata_cache_miss();

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let request = Self::build_direct_get_request(
            &destination,
            "application/json",
            auth,
            cache_validator.as_ref(),
        )?;
        let http_start = std::time::Instant::now();
        let mut response = match self
            .send_metadata_request_with_npmrc_auth(request, auth)
            .await
        {
            Ok(r) => {
                timings.http_ms = http_start.elapsed().as_millis();
                r
            }
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                tracing::debug!("metadata cache revalidated (custom full display 304)");
                return finish!(Ok(FullPackageMetadataOutcome::Full(Box::new(
                    TimedPackageMetadata {
                        metadata: cached.value,
                        timings,
                    }
                ))));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            timings.not_modified = false;
            let request =
                Self::build_direct_get_request(&destination, "application/json", auth, None)?;
            let retry_http_start = std::time::Instant::now();
            response = match self
                .send_metadata_request_with_npmrc_auth(request, auth)
                .await
            {
                Ok(r) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(retry_http_start.elapsed().as_millis());
                    r
                }
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (parsed, body_timings) = super::body::parse_capped_metadata_attempt(
            response,
            MAX_METADATA_BYTES,
            &format!(
                "revalidate_npm_metadata_from_full_display {name} @ {}",
                super::config::safe_url_for_diagnostic(base_url)
            ),
            |buf| serde_json::from_slice::<PackageMetadata>(buf),
        )
        .await;
        if body_timings.cap_exceeded {
            return finish!(Ok(FullPackageMetadataOutcome::ExceededSizeCap));
        }
        let metadata = match parsed {
            Ok(m) => m,
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "custom npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        timings.body_read_ms = body_timings.body_read_ms;
        timings.json_decode_ms = body_timings.json_parse_ms;
        timings.body_bytes = body_timings.body_bytes;
        self.write_metadata_cache_with_directive(
            &cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok(FullPackageMetadataOutcome::Full(Box::new(
            TimedPackageMetadata { metadata, timings }
        ))))
    }

    async fn get_npm_metadata_from_full_for_resolver_inner(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        use_cache: bool,
    ) -> Result<std::sync::Arc<PackageMetadata>, LpmError> {
        if auth.is_none()
            && self.is_npm_registry(base_url)
            && self.is_strict_default_npm_registry_url(base_url)
        {
            return self
                .get_npm_metadata_direct_full_for_resolver_inner(name, use_cache, true)
                .await;
        }
        crate::timing::record_metadata_request(name);
        let base_url = base_url.trim_end_matches('/');
        let destination = RequestDestination::parse(&npm_packument_url(base_url, name))?;
        let cache_key = self
            .npm_custom_full_resolver_metadata_cache_key(base_url, name, auth)
            .ok_or_else(|| {
                LpmError::Network(format!(
                    "invalid custom registry URL for {name}: {}",
                    super::config::safe_url_for_diagnostic(base_url)
                ))
            })?;
        let resolver_memory_key = format!("custom:{cache_key}");
        let flight_token = metadata_fetch_flight_token(&cache_key);

        if use_cache
            && let Some(cached) = self.read_metadata_memory_cache_arc(&resolver_memory_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        if use_cache
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
        {
            if batch_metadata_entry_matches_name(name, &cached.value) {
                crate::timing::record_metadata_cache_hit();
                tracing::debug!("metadata cache hit (custom full resolver)");
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return Ok(value);
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }

        let flight = flight_token.lock().await;
        if use_cache
            && flight.should_recheck_disk()
            && let Some(cached) = self.read_metadata_memory_cache_arc(&resolver_memory_key)
            && batch_metadata_entry_matches_name(name, &cached)
        {
            crate::timing::record_metadata_cache_hit();
            return Ok(cached);
        }
        if use_cache
            && flight.should_recheck_disk()
            && let Some(cached) = self
                .read_metadata_cache_entry_as_async::<PackageMetadata>(&cache_key)
                .await
        {
            if batch_metadata_entry_matches_name(name, &cached.value) {
                crate::timing::record_metadata_cache_hit();
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return Ok(value);
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }
        crate::timing::record_metadata_cache_miss();

        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let request = Self::build_direct_get_request(
            &destination,
            "application/json",
            auth,
            cache_validator.as_ref(),
        )?;
        let mut response = match self
            .send_metadata_request_with_npmrc_auth(request, auth)
            .await
        {
            Ok(r) => r,
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                tracing::debug!("metadata cache revalidated (custom full resolver 304)");
                let value = std::sync::Arc::new(cached.value);
                self.remember_metadata_for_command_arc(
                    &resolver_memory_key,
                    std::sync::Arc::clone(&value),
                    cached.remaining_freshness,
                );
                return finish!(Ok(value));
            }
            let request =
                Self::build_direct_get_request(&destination, "application/json", auth, None)?;
            response = match self
                .send_metadata_request_with_npmrc_auth(request, auth)
                .await
            {
                Ok(r) => r,
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let metadata =
            match parse_capped_metadata::<preferred::resolver_cache::ResolverFullMetadata>(
                response,
                &format!(
                    "get_npm_metadata_from_full_for_resolver {name} @ {}",
                    super::config::safe_url_for_diagnostic(base_url)
                ),
            )
            .await
            {
                Ok(m) => m.0,
                Err(e) => return finish!(Err(e)),
            };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "custom npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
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
        let fresh_for = written
            .as_ref()
            .map(|w| w.fresh_for)
            .or_else(|| cache_directive.local_freshness())
            .unwrap_or_default();
        self.remember_metadata_for_command_arc(
            &resolver_memory_key,
            std::sync::Arc::clone(&metadata),
            fresh_for,
        );
        finish!(Ok(metadata))
    }

    async fn get_npm_metadata_from_full_inner(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        use_cache: bool,
    ) -> Result<PackageMetadata, LpmError> {
        self.get_npm_metadata_from_full_inner_with_timings(base_url, name, auth, use_cache)
            .await
            .map(|timed| timed.metadata)
    }

    async fn get_npm_metadata_from_full_inner_with_timings(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        use_cache: bool,
    ) -> Result<TimedPackageMetadata, LpmError> {
        if auth.is_none()
            && self.is_npm_registry(base_url)
            && self.is_strict_default_npm_registry_url(base_url)
        {
            let started = std::time::Instant::now();
            let (metadata, cache_hit) = self
                .get_npm_metadata_direct_full_inner_with_hit(name, use_cache, true)
                .await?;
            let elapsed_ms = started.elapsed().as_millis();
            let timings = PackageMetadataFetchTimings {
                cache_hit,
                cache_read_ms: if cache_hit { elapsed_ms } else { 0 },
                http_ms: if cache_hit { 0 } else { elapsed_ms },
                ..Default::default()
            };
            return Ok(TimedPackageMetadata { metadata, timings });
        }
        crate::timing::record_metadata_request(name);
        let destination = RequestDestination::parse(&npm_packument_url(base_url, name))?;
        let url = destination.as_str();
        let cache_key = format!(
            "npm-full:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        );
        let mut timings = PackageMetadataFetchTimings::default();

        if use_cache && let Some((cached, _etag)) = self.read_metadata_cache_async(&cache_key).await
        {
            if batch_metadata_entry_matches_name(name, &cached) {
                crate::timing::record_metadata_cache_hit();
                timings.cache_hit = true;
                tracing::debug!("metadata cache hit (custom full)");
                return Ok(TimedPackageMetadata {
                    metadata: cached,
                    timings,
                });
            }
            self.invalidate_metadata_cache_key(&cache_key);
        }
        crate::timing::record_metadata_cache_miss();

        let validator_start = std::time::Instant::now();
        let cache_validator = self.read_cache_validator_async(&cache_key).await;
        timings.validator_read_ms = validator_start.elapsed().as_millis();
        timings.cache_age_seconds = cache_validator
            .as_ref()
            .and_then(|validator| validator.age_seconds);
        let rpc_start = std::time::Instant::now();
        macro_rules! finish {
            ($expr:expr) => {{
                let r = $expr;
                crate::timing::record_rpc(rpc_start.elapsed());
                r
            }};
        }

        let request = Self::build_direct_get_request(
            &destination,
            "application/json",
            auth,
            cache_validator.as_ref(),
        )?;
        let http_start = std::time::Instant::now();
        let mut response = match self
            .send_metadata_request_with_npmrc_auth(request, auth)
            .await
        {
            Ok(r) => {
                timings.http_ms = http_start.elapsed().as_millis();
                r
            }
            Err(e) => return finish!(Err(e)),
        };
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            timings.not_modified = true;
            let cache_304_start = std::time::Instant::now();
            if let Some(cached) = self
                .cached_metadata_after_304(
                    &cache_key,
                    &response,
                    cache_validator.as_ref(),
                    |metadata| batch_metadata_entry_matches_name(name, metadata),
                )
                .await
            {
                timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
                tracing::debug!("metadata cache revalidated (custom full 304)");
                return finish!(Ok(TimedPackageMetadata {
                    metadata: cached.value,
                    timings,
                }));
            }
            timings.cache_after_304_ms = cache_304_start.elapsed().as_millis();
            timings.not_modified = false;
            let request =
                Self::build_direct_get_request(&destination, "application/json", auth, None)?;
            let retry_http_start = std::time::Instant::now();
            response = match self
                .send_metadata_request_with_npmrc_auth(request, auth)
                .await
            {
                Ok(r) => {
                    timings.http_ms = timings
                        .http_ms
                        .saturating_add(retry_http_start.elapsed().as_millis());
                    r
                }
                Err(e) => return finish!(Err(e)),
            };
        }
        let etag = Self::response_etag(&response);
        let cache_directive = Self::metadata_cache_directive(response.headers());
        let (metadata, body_timings) = match parse_capped_metadata_with_timing::<PackageMetadata>(
            response,
            &format!(
                "get_npm_metadata_from_full {name} @ {}",
                super::config::safe_url_for_diagnostic(base_url)
            ),
        )
        .await
        {
            Ok(m) => m,
            Err(e) => return finish!(Err(e)),
        };
        let metadata =
            match Self::validate_package_metadata_identity(name, metadata, "custom npm registry") {
                Ok(metadata) => metadata,
                Err(error) => return finish!(Err(error)),
            };
        timings.body_read_ms = body_timings.body_read_ms;
        timings.json_decode_ms = body_timings.json_parse_ms;
        timings.body_bytes = body_timings.body_bytes;
        self.write_metadata_cache_with_directive(
            &cache_key,
            &metadata,
            etag.as_deref(),
            cache_directive,
        );
        finish!(Ok(TimedPackageMetadata { metadata, timings }))
    }

    pub fn get_registry_signing_keys<'fut>(
        &'fut self,
        base_url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<Vec<RegistrySigningKey>, LpmError>> {
        Box::pin(async move {
            self.get_registry_signing_keys_arc(base_url, auth)
                .await
                .map(|keys| keys.to_vec())
        })
    }

    pub fn get_registry_signing_keys_arc<'fut>(
        &'fut self,
        base_url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<Arc<[RegistrySigningKey]>, LpmError>> {
        Box::pin(async move {
            self.fetch_registry_signing_keys_arc(base_url, auth, None)
                .await
        })
    }

    /// Re-fetch signing keys from the network, bypassing process-memory cache.
    /// Used after a signature `keyid` misses the cached keys.
    pub fn refresh_registry_signing_keys_arc<'fut>(
        &'fut self,
        base_url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<Arc<[RegistrySigningKey]>, LpmError>> {
        Box::pin(async move {
            self.fetch_registry_signing_keys_arc(base_url, auth, Some(std::time::Duration::ZERO))
                .await
        })
    }

    /// Re-fetch signing keys from the network only if the cached entry is absent
    /// or at least `stale_after` old, preventing uncached request storms on
    /// repeated unknown `keyid` lookups while still picking up key rotations in
    /// long-lived processes.
    pub fn refresh_registry_signing_keys_arc_if_stale<'fut>(
        &'fut self,
        base_url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
        stale_after: std::time::Duration,
    ) -> lpm_common::BoxFuture<'fut, Result<Arc<[RegistrySigningKey]>, LpmError>> {
        Box::pin(async move {
            self.fetch_registry_signing_keys_arc(base_url, auth, Some(stale_after))
                .await
        })
    }

    async fn fetch_registry_signing_keys_arc(
        &self,
        base_url: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        refresh_if_older_than: Option<std::time::Duration>,
    ) -> Result<Arc<[RegistrySigningKey]>, LpmError> {
        #[derive(serde::Deserialize)]
        struct KeysResponse {
            #[serde(default)]
            keys: Vec<RegistrySigningKey>,
        }

        let destination = RequestDestination::parse(&format!(
            "{}/-/npm/v1/keys",
            base_url.trim_end_matches('/')
        ))?;
        let url = destination.as_str();
        let cache_key = format!(
            "registry-signing-keys:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        );
        let cache_entry_is_usable = |entry: &CachedRegistrySigningKeys| -> bool {
            match refresh_if_older_than {
                None => true,
                Some(stale_after) if stale_after.is_zero() => false,
                Some(stale_after) => entry.fetched_at.elapsed() < stale_after,
            }
        };
        {
            let cache = self
                .registry_signing_keys_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = cache.get(&cache_key)
                && cache_entry_is_usable(entry)
            {
                return Ok(Arc::clone(&entry.keys));
            }
        }

        let _flight = metadata_fetch_flight_guard(&cache_key).await;
        {
            let cache = self
                .registry_signing_keys_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = cache.get(&cache_key)
                && cache_entry_is_usable(entry)
            {
                return Ok(Arc::clone(&entry.keys));
            }
        }

        // Signing keys are trust anchors: never read from or persist to the
        // unauthenticated metadata disk cache. Process-memory caching plus the
        // per-key flight guard coalesces concurrent fetches within one run.
        let request = Self::build_direct_get_request(&destination, "application/json", auth, None)?;
        let replay = MetadataReplay::of(self, &request, MetadataRoute::Package { auth });
        let response = match self
            .send_request_with_retry_and_npmrc_auth(request, None, auth)
            .await
        {
            Ok(response) => MetadataResponse::new(response, replay),
            Err(error) if error.is_not_found() => {
                let empty: Arc<[RegistrySigningKey]> = Arc::from(Vec::new());
                let mut cache = self
                    .registry_signing_keys_cache
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.insert(
                    cache_key,
                    CachedRegistrySigningKeys {
                        keys: Arc::clone(&empty),
                        fetched_at: std::time::Instant::now(),
                    },
                );
                return Ok(empty);
            }
            Err(error) => return Err(error),
        };
        let parsed =
            parse_capped_metadata::<KeysResponse>(response, "get_registry_signing_keys").await?;
        let keys: Arc<[RegistrySigningKey]> = Arc::from(parsed.keys);
        let mut cache = self
            .registry_signing_keys_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(
            cache_key,
            CachedRegistrySigningKeys {
                keys: Arc::clone(&keys),
                fetched_at: std::time::Instant::now(),
            },
        );
        Ok(keys)
    }

    /// Fan-out npm metadata fetches at `max_concurrency`, direct to
    /// `registry.npmjs.org`, with **halve-on-429** adaptive back-pressure.
    ///
    /// Returned vector is in input order; each entry is a per-package
    /// `Result`. Per-package failures do NOT abort the batch, which lets
    /// the walker log + continue.
    ///
    /// ## Halve-on-429
    ///
    /// If any in-flight request is rate-limited
    /// ([`LpmError::is_rate_limited`]), the effective concurrency is halved
    /// for the remainder of this call.
    /// Floor is 4. This is a one-way ratchet per call; the next
    /// `parallel_fetch_npm_manifests` invocation starts fresh.
    ///
    /// Implementation: halving combines two mechanisms to handle both
    /// partial and full saturation:
    ///
    /// 1. **Immediate forget** — the 429-observing task synchronously
    ///    `forget()`s as many permits as are currently free in the
    ///    semaphore. If the pool is fully saturated, this forgets zero.
    /// 2. **Deferred forget** — any shortfall is recorded in a shared
    ///    `forget_debt` counter. Every task, as it completes, checks the
    ///    debt and — if non-zero — forgets its own permit (returning
    ///    nothing to the pool) and decrements the debt. Over the next
    ///    few task completions the pool shrinks to the halved size.
    ///
    /// This fixes the silent-no-op under full saturation: when every
    /// permit is checked out, `try_acquire_owned` returns zero, so the
    /// old code registered a halve event without actually halving. The
    /// debt-on-completion path ensures the ceiling genuinely moves.
    ///
    /// `halve_events` counts only calls that registered debt + forgets
    /// — it is only incremented when either an immediate forget or a
    /// debt-add actually happened, so stats cannot claim halving when
    /// no effective reduction occurred.
    ///
    /// Rationale: `send_with_retry` already handles per-request 429s
    /// with `Retry-After`. What `send_with_retry` can't do is reduce
    /// the batch's aggregate pressure on npm — that needs batch-level
    /// knowledge.
    ///
    /// Returned [`FanOutStats`] surfaces the halve events so callers
    /// can record them in observability without interpreting errors.
    #[allow(clippy::type_complexity)]
    pub fn parallel_fetch_npm_manifests<'fut>(
        self: &'fut Arc<Self>,
        names: &'fut [String],
        max_concurrency: usize,
    ) -> lpm_common::BoxFuture<
        'fut,
        (
            Vec<(String, Result<PackageMetadata, LpmError>)>,
            FanOutStats,
        ),
    > {
        Box::pin(async move {
            self.parallel_fetch_npm_manifests_inner(
                names,
                max_concurrency,
                crate::timing::metadata_fetch_detail_enabled(),
            )
            .await
        })
    }

    pub(super) async fn parallel_fetch_npm_manifests_inner(
        self: &Arc<Self>,
        names: &[String],
        max_concurrency: usize,
        trace_metadata_fetches: bool,
    ) -> (
        Vec<(String, Result<PackageMetadata, LpmError>)>,
        FanOutStats,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Semaphore;

        const CONCURRENCY_FLOOR: usize = 4;

        let initial = max_concurrency.max(CONCURRENCY_FLOOR);
        let semaphore = Arc::new(Semaphore::new(initial));
        // Tracks the current effective ceiling (initial minus forgotten
        // permits, whether forgotten immediately or via debt).
        let current_ceiling = Arc::new(AtomicUsize::new(initial));
        // Permits still owed to the halving mechanism. Task completions
        // consume debt before returning their permit to the pool.
        let forget_debt = Arc::new(AtomicUsize::new(0));
        let halve_events = Arc::new(AtomicUsize::new(0));

        let mut futures = Vec::with_capacity(names.len());
        for (idx, name) in names.iter().enumerate() {
            let sem = semaphore.clone();
            let ceiling = current_ceiling.clone();
            let debt = forget_debt.clone();
            let halves = halve_events.clone();
            let client = self.clone();
            let name = name.clone();
            futures.push(tokio::spawn(async move {
                // `acquire_owned` returns a permit that auto-releases on
                // drop UNLESS we call `forget()` (used for halve-on-429).
                let permit = match sem.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => {
                        return (
                            idx,
                            name,
                            Err(LpmError::Network(
                                "fanout semaphore closed before fetch".into(),
                            )),
                        );
                    }
                };

                let result = if trace_metadata_fetches {
                    let total_start = std::time::Instant::now();
                    client
                        .get_npm_metadata_direct_with_timings(&name)
                        .await
                        .map(|timed| {
                            let timings = timed.timings;
                            let version_count = timed.metadata.versions.len() as u64;
                            let total_ms = total_start.elapsed().as_millis();
                            crate::timing::record_metadata_fetch_detail(
                                crate::timing::MetadataFetchDetailRecord {
                                    package: name.clone(),
                                    route: "npm_direct",
                                    total_ms,
                                    raw_fetch_ms: total_ms,
                                    cache_read_ms: timings.cache_read_ms,
                                    validator_read_ms: timings.validator_read_ms,
                                    http_ms: timings.http_ms,
                                    body_read_ms: timings.body_read_ms,
                                    json_decode_ms: timings.json_decode_ms,
                                    cache_after_304_ms: timings.cache_after_304_ms,
                                    cache_write_dispatch_ms: timings.cache_write_dispatch_ms,
                                    body_bytes: timings.body_bytes,
                                    version_count,
                                    cache_hit: timings.cache_hit,
                                    not_modified: timings.not_modified,
                                    ..crate::timing::MetadataFetchDetailRecord::default()
                                },
                            );
                            timed.metadata
                        })
                } else {
                    client.get_npm_metadata_direct(&name).await
                };

                if result.as_ref().is_err_and(LpmError::is_rate_limited) {
                    // Atomically claim a halving step against `ceiling`
                    // via a CAS loop. Without this, two concurrent 429s
                    // can both read `current=8` before either decrements,
                    // both enqueue `want_forget=4` of debt, and the 8
                    // subsequent completions drive effective pool to 0 —
                    // below the floor. CAS on the ceiling is the only
                    // way to make "decide how much to halve" atomic WRT
                    // other 429-handlers; a CAS on debt alone can't help
                    // because each handler's `want_forget` is computed
                    // from a stale ceiling.
                    //
                    // Loop ends in one of two states:
                    //   - We committed the decrement: ceiling is now
                    //     `current - want_forget`. We own `want_forget`
                    //     permits to forget (via immediate `try_acquire`
                    //     + deferred debt); the pool physical size
                    //     catches up as completions pay debt.
                    //   - Ceiling dropped to/below floor before we won
                    //     the CAS: nothing more to halve. Exit without
                    //     adding debt (another handler did our work).
                    loop {
                        let current = ceiling.load(Ordering::SeqCst);
                        if current <= CONCURRENCY_FLOOR {
                            break; // at floor; nothing more to halve
                        }
                        let want_forget = (current / 2).min(current - CONCURRENCY_FLOOR);
                        let new_ceiling = current - want_forget;
                        if ceiling
                            .compare_exchange(
                                current,
                                new_ceiling,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_err()
                        {
                            continue; // another handler moved ceiling; retry
                        }

                        // We own `want_forget` permits to remove. Split
                        // between immediate forgets (pool has free
                        // permits right now) and deferred debt (saturated;
                        // next task completions forget their permits).
                        let mut forgot_now = 0usize;
                        while forgot_now < want_forget {
                            match sem.clone().try_acquire_owned() {
                                Ok(p) => {
                                    p.forget();
                                    forgot_now += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        let shortfall = want_forget - forgot_now;
                        if shortfall > 0 {
                            debt.fetch_add(shortfall, Ordering::SeqCst);
                        }
                        halves.fetch_add(1, Ordering::SeqCst);
                        tracing::debug!(
                            "parallel_fetch_npm_manifests: halving after 429 on {name} \
                             (immediate={forgot_now}, deferred_debt={shortfall}, \
                             ceiling {current}→{new_ceiling})"
                        );
                        break;
                    }
                }

                // Task completion: pay down any outstanding forget debt
                // by forgetting our own permit instead of returning it.
                // CAS loop avoids double-decrement races when several
                // completions race on the same debt.
                let mut paid_debt = false;
                loop {
                    let d = debt.load(Ordering::SeqCst);
                    if d == 0 {
                        break;
                    }
                    match debt.compare_exchange(d, d - 1, Ordering::SeqCst, Ordering::SeqCst) {
                        Ok(_) => {
                            paid_debt = true;
                            break;
                        }
                        Err(_) => continue, // raced; retry
                    }
                }
                if paid_debt {
                    // Forget our own permit to satisfy the debt. Ceiling
                    // was already decremented at CAS time in the
                    // halve-step above — do NOT decrement again here or
                    // the ceiling lags behind reality by (debt paid).
                    permit.forget();
                } else {
                    drop(permit);
                }

                (idx, name, result)
            }));
        }

        let mut results: Vec<(usize, String, Result<PackageMetadata, LpmError>)> =
            Vec::with_capacity(names.len());
        for fut in futures {
            match fut.await {
                Ok(entry) => results.push(entry),
                Err(join_err) => {
                    results.push((
                        0,
                        String::new(),
                        Err(LpmError::Network(format!(
                            "fanout task panicked: {join_err}"
                        ))),
                    ));
                }
            }
        }
        results.sort_by_key(|(idx, _, _)| *idx);
        let out: Vec<(String, Result<PackageMetadata, LpmError>)> =
            results.into_iter().map(|(_, n, r)| (n, r)).collect();

        let stats = FanOutStats {
            initial_concurrency: initial,
            final_concurrency: current_ceiling.load(Ordering::SeqCst),
            halve_events: halve_events.load(Ordering::SeqCst),
        };
        (out, stats)
    }
}

fn package_metadata_from_version_doc(
    expected_name: &str,
    expected_version: &str,
    version_metadata: VersionMetadata,
) -> Result<PackageMetadata, LpmError> {
    if version_metadata.name != expected_name || version_metadata.version != expected_version {
        return Err(LpmError::Registry(format!(
            "npm version metadata returned {}@{} when requesting {expected_name}@{expected_version}",
            version_metadata.name, version_metadata.version
        )));
    }

    let mut versions = std::collections::HashMap::with_capacity(1);
    versions.insert(expected_version.to_string(), version_metadata);
    Ok(PackageMetadata {
        name: expected_name.to_string(),
        description: None,
        license: None,
        homepage: None,
        modified: None,
        dist_tags: std::collections::HashMap::new(),
        versions,
        time: std::collections::HashMap::new(),
        downloads: None,
        distribution_mode: None,
        package_type: None,
        latest_version: None,
        latest_hint: Default::default(),
        ecosystem: None,
    })
}

fn package_metadata_matches_version_doc(
    expected_name: &str,
    expected_version: &str,
    metadata: &PackageMetadata,
) -> bool {
    if metadata.name != expected_name || metadata.versions.len() != 1 {
        return false;
    }
    metadata
        .versions
        .get(expected_version)
        .is_some_and(|version| version.name == expected_name && version.version == expected_version)
}

#[cfg(test)]
mod flight_tests {
    use super::*;

    #[tokio::test]
    async fn flight_token_requests_disk_recheck_when_concurrent_flight_completes_before_lock() {
        let key = "flight-token-generation-test-key";
        let first_token = metadata_fetch_flight_token(key);
        let second_token = metadata_fetch_flight_token(key);

        let first_guard = first_token.lock().await;
        assert!(!first_guard.should_recheck_disk());
        drop(first_guard);

        // Second caller acquires via `try_lock_owned` (`waited == false`),
        // yet MUST re-check disk because `first_guard` completed after `second_token` was captured.
        let second_guard = second_token.lock().await;
        assert!(!second_guard.waited);
        assert!(second_guard.should_recheck_disk());
    }
}
