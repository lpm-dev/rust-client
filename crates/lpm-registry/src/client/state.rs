use super::*;

pub(super) struct MetadataMemoryEntry<T> {
    pub(super) value: Arc<T>,
    pub(super) expires_at: std::time::Instant,
}

pub(super) type MetadataMemoryCache =
    Arc<std::sync::Mutex<HashMap<String, MetadataMemoryEntry<PackageMetadata>>>>;
pub(super) type ReleaseTimeMemoryCache =
    Arc<std::sync::Mutex<HashMap<String, MetadataMemoryEntry<ReleaseTimeMetadata>>>>;
pub(super) type MetadataRouteOverrides =
    Arc<std::sync::Mutex<HashMap<String, crate::route::RouteMode>>>;
#[derive(Clone, Copy)]
pub(super) enum MetadataCommandCachePolicy {
    StoreUntil(std::time::Instant),
    NoStore,
}
pub(super) type MetadataCommandCachePolicies =
    Arc<std::sync::Mutex<HashMap<String, MetadataCommandCachePolicy>>>;
pub(super) struct CachedRegistrySigningKeys {
    pub(super) keys: Arc<[RegistrySigningKey]>,
    pub(super) fetched_at: std::time::Instant,
}

pub(super) type RegistrySigningKeysCache =
    Arc<std::sync::RwLock<HashMap<String, CachedRegistrySigningKeys>>>;
pub(super) const MAX_NPMRC_TLS_CLIENT_SETS: usize = 64;
const HTTP_CLIENTS_PER_TLS_SET: u64 = 3;

#[derive(Debug)]
pub(super) struct TlsMaterialBudget {
    used: std::sync::atomic::AtomicU64,
    global_root_bytes: u64,
    global_identity_bytes: std::sync::atomic::AtomicU64,
    read_lock: std::sync::Mutex<()>,
}

impl TlsMaterialBudget {
    pub(super) fn new(initial_bytes: u64) -> Result<Self, LpmError> {
        Self::new_with_retained_source(initial_bytes, 0)
    }

    pub(super) fn new_with_retained_source(
        initial_bytes: u64,
        retained_source_bytes: u64,
    ) -> Result<Self, LpmError> {
        let retained_bytes = initial_bytes
            .checked_mul(HTTP_CLIENTS_PER_TLS_SET)
            .and_then(|bytes| bytes.checked_add(retained_source_bytes))
            .ok_or_else(|| LpmError::Cert("global npmrc TLS material size overflow".into()))?;
        if retained_bytes > lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES {
            return Err(LpmError::Cert(format!(
                "effective npmrc TLS material requires approximately {retained_bytes} retained bytes, exceeding the {}-byte aggregate limit",
                lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES
            )));
        }
        Ok(Self {
            used: std::sync::atomic::AtomicU64::new(retained_bytes),
            global_root_bytes: initial_bytes,
            global_identity_bytes: std::sync::atomic::AtomicU64::new(0),
            read_lock: std::sync::Mutex::new(()),
        })
    }

    pub(super) fn reserve(&self, additional_bytes: u64, context: &str) -> Result<(), LpmError> {
        let _read_guard = self
            .read_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reserve_locked(additional_bytes, context)
    }

    fn reserve_locked(&self, additional_bytes: u64, context: &str) -> Result<(), LpmError> {
        use std::sync::atomic::Ordering;
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let total = used
                .checked_add(additional_bytes)
                .ok_or_else(|| LpmError::Cert(format!("{context}: TLS material size overflow")))?;
            if total > lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES {
                return Err(LpmError::Cert(format!(
                    "{context}: effective npmrc TLS material would require {total} bytes, exceeding the {}-byte aggregate limit",
                    lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES
                )));
            }
            match self
                .used
                .compare_exchange_weak(used, total, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => used = actual,
            }
        }
    }

    pub(super) fn read_material<'a>(
        &'a self,
        path: &std::path::Path,
        context: &str,
    ) -> Result<(Vec<u8>, std::fs::Metadata, TlsMaterialReservation<'a>), LpmError> {
        use std::sync::atomic::Ordering;

        let _read_guard = self
            .read_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let used = self.used.load(Ordering::Acquire);
        let available = lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES.saturating_sub(used);
        let read_limit = available.min(lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES);
        let (bytes, metadata) = lpm_common::read_regular_file_capped_with_metadata(
            path, read_limit,
        )
        .map_err(|error| {
            if matches!(error, lpm_common::BoundedReadError::TooLarge { .. })
                && read_limit < lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES
            {
                LpmError::Cert(format!(
                    "{context}: TLS material would exceed the {}-byte aggregate limit",
                    lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES
                ))
            } else {
                LpmError::Cert(format!("{context}: {error}"))
            }
        })?;
        let reserved_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.reserve_locked(reserved_bytes, context)?;
        Ok((
            bytes,
            metadata,
            TlsMaterialReservation {
                budget: self,
                bytes: reserved_bytes,
                committed: false,
            },
        ))
    }

    pub(super) fn reserve_client_set(
        &self,
        origin_root_bytes: u64,
        per_origin_identity_bytes: Option<u64>,
        context: &str,
    ) -> Result<u64, LpmError> {
        use std::sync::atomic::Ordering;

        let identity_bytes = per_origin_identity_bytes
            .unwrap_or_else(|| self.global_identity_bytes.load(Ordering::Acquire));
        let retained_bytes = self
            .global_root_bytes
            .checked_add(origin_root_bytes)
            .and_then(|bytes| bytes.checked_add(identity_bytes))
            .and_then(|bytes| bytes.checked_mul(HTTP_CLIENTS_PER_TLS_SET))
            .ok_or_else(|| LpmError::Cert(format!("{context}: TLS material size overflow")))?;
        self.reserve(retained_bytes, context)?;
        Ok(retained_bytes)
    }

    pub(super) fn set_global_identity_bytes(&self, bytes: u64) -> Result<(), LpmError> {
        use std::sync::atomic::Ordering;

        self.global_identity_bytes
            .compare_exchange(0, bytes, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| LpmError::Cert("global npmrc TLS identity was initialized twice".into()))
    }

    pub(super) fn reserve_temporary(
        &self,
        bytes: u64,
        context: &str,
    ) -> Result<TlsMaterialReservation<'_>, LpmError> {
        self.reserve(bytes, context)?;
        Ok(TlsMaterialReservation {
            budget: self,
            bytes,
            committed: false,
        })
    }

    pub(super) fn release(&self, bytes: u64) {
        use std::sync::atomic::Ordering;

        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

pub(super) struct TlsMaterialReservation<'a> {
    budget: &'a TlsMaterialBudget,
    bytes: u64,
    committed: bool,
}

impl TlsMaterialReservation<'_> {
    pub(super) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for TlsMaterialReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.release(self.bytes);
        }
    }
}

#[cfg(test)]
mod tls_material_budget_tests {
    use super::*;

    #[test]
    fn replacing_per_origin_identity_is_not_charged_for_the_global_identity() {
        let global_identity_bytes = 4 * 1024 * 1024;
        let budget = TlsMaterialBudget::new_with_retained_source(
            0,
            global_identity_bytes * HTTP_CLIENTS_PER_TLS_SET,
        )
        .unwrap();
        budget
            .set_global_identity_bytes(global_identity_bytes)
            .unwrap();

        let reserved = budget
            .reserve_client_set(0, Some(1024 * 1024), "replacing identity")
            .expect("the replacement identity must fit within the remaining budget");

        assert_eq!(reserved, 3 * 1024 * 1024);
    }
}

/// Aggregate capacity retained by one file-backed compressed archive.
#[derive(Debug)]
pub struct CompressedTarballSpoolReservation {
    pub(super) permit: tokio::sync::OwnedSemaphorePermit,
    pub(super) reserved_bytes: u64,
}

impl CompressedTarballSpoolReservation {
    /// Reject a spool that would retain more bytes than it reserved.
    pub fn ensure_size(&self, bytes: u64) -> Result<(), LpmError> {
        if bytes > self.reserved_bytes {
            return Err(LpmError::Registry(format!(
                "compressed tarball exceeded its reserved spool size ({bytes} bytes > {} bytes reserved)",
                self.reserved_bytes
            )));
        }
        Ok(())
    }

    pub(super) fn retain_bytes(&mut self, bytes: u64) -> Result<(), LpmError> {
        self.ensure_size(bytes)?;
        let retained_permits = super::tarball::compressed_tarball_spool_permits(bytes);
        let excess = self.permit.num_permits().saturating_sub(retained_permits);
        if excess > 0 {
            drop(self.permit.split(excess));
        }
        self.reserved_bytes = bytes;
        Ok(())
    }
}

/// Result of a verified tarball download. The tarball is spooled to a temp file
/// on disk — only the SRI hash and byte count are kept in memory.
#[derive(Debug)]
pub struct DownloadedTarball {
    /// Temp file containing the raw compressed tarball. Deleted on drop.
    pub file: tempfile::NamedTempFile,
    /// Verified SRI in the declaration's algorithm, or SHA-512 for TOFU.
    pub sri: String,
    /// Canonical SHA-512 SRI used for content-addressed object storage.
    pub sha512_sri: String,
    /// Compressed size in bytes.
    pub compressed_size: u64,
    _spool_reservation: CompressedTarballSpoolReservation,
}

// A Drop implementation prevents disjoint closure capture from separating the
// temporary file from its budget when a blocking consumer outlives its waiter.
impl Drop for DownloadedTarball {
    fn drop(&mut self) {}
}

impl DownloadedTarball {
    /// Build a file-backed archive while retaining its aggregate spool budget.
    pub fn new(
        file: tempfile::NamedTempFile,
        sri: String,
        sha512_sri: String,
        compressed_size: u64,
        mut spool_reservation: CompressedTarballSpoolReservation,
    ) -> Result<Self, LpmError> {
        spool_reservation.retain_bytes(compressed_size)?;
        Ok(Self {
            file,
            sri,
            sha512_sri,
            compressed_size,
            _spool_reservation: spool_reservation,
        })
    }
}

/// Small compressed tarball held in memory under a bounded process-wide byte budget.
#[derive(Debug)]
pub struct BufferedTarball {
    /// Raw compressed tarball bytes.
    pub bytes: Vec<u8>,
    /// Verified SRI in the declaration's algorithm, or SHA-512 for TOFU.
    pub sri: String,
    /// Canonical SHA-512 SRI used for content-addressed object storage.
    pub sha512_sri: String,
    _memory_permit: tokio::sync::OwnedSemaphorePermit,
}

// A Drop implementation prevents disjoint closure capture from separating
// the buffered bytes from their memory budget permit.
impl Drop for BufferedTarball {
    fn drop(&mut self) {}
}

impl BufferedTarball {
    pub(super) fn new(
        mut bytes: Vec<u8>,
        sri: String,
        sha512_sri: String,
        mut memory_permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        if bytes.capacity() > bytes.len().saturating_add(64 * 1024) {
            bytes.shrink_to_fit();
        }
        let retained_bytes = bytes.capacity().max(bytes.len()) as u64;
        let retained_permits = super::tarball::in_memory_tarball_permits(retained_bytes);
        let excess = memory_permit.num_permits().saturating_sub(retained_permits);
        if excess > 0 {
            drop(memory_permit.split(excess));
        }
        Self {
            bytes,
            sri,
            sha512_sri,
            _memory_permit: memory_permit,
        }
    }
}

/// Verified tarball download stored either in bounded memory (for small archives)
/// or spooled to a temporary file on disk.
#[derive(Debug)]
pub enum AdaptiveDownloadedTarball {
    InMemory(BufferedTarball),
    File(DownloadedTarball),
}

impl AdaptiveDownloadedTarball {
    #[inline]
    pub fn sri(&self) -> &str {
        match self {
            Self::InMemory(buffered) => &buffered.sri,
            Self::File(file) => &file.sri,
        }
    }

    #[inline]
    pub fn sha512_sri(&self) -> &str {
        match self {
            Self::InMemory(buffered) => &buffered.sha512_sri,
            Self::File(file) => &file.sha512_sri,
        }
    }

    #[inline]
    pub fn compressed_size(&self) -> u64 {
        match self {
            Self::InMemory(buffered) => buffered.bytes.len() as u64,
            Self::File(file) => file.compressed_size,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PackageMetadataFetchTimings {
    /// The selected version came from the full-history representation.
    pub selected_from_history: bool,
    pub cache_hit: bool,
    pub not_modified: bool,
    pub cache_age_seconds: Option<u64>,
    pub cache_read_ms: u128,
    pub validator_read_ms: u128,
    pub http_ms: u128,
    pub body_read_ms: u128,
    pub json_decode_ms: u128,
    pub cache_after_304_ms: u128,
    pub cache_write_dispatch_ms: u128,
    pub body_bytes: u64,
}

impl PackageMetadataFetchTimings {
    pub(super) fn add_attempt(&mut self, earlier: &Self) {
        self.cache_read_ms += earlier.cache_read_ms;
        self.validator_read_ms += earlier.validator_read_ms;
        self.http_ms += earlier.http_ms;
        self.body_read_ms += earlier.body_read_ms;
        self.json_decode_ms += earlier.json_decode_ms;
        self.cache_after_304_ms += earlier.cache_after_304_ms;
        self.cache_write_dispatch_ms += earlier.cache_write_dispatch_ms;
        self.body_bytes += earlier.body_bytes;
    }

    /// Merge an attempt that overlapped this one. Transfer intervals overlap in
    /// wall time, so they keep the longer interval; local work and bytes add.
    pub(super) fn add_concurrent_attempt(&mut self, overlapping: &Self) {
        self.cache_read_ms += overlapping.cache_read_ms;
        self.validator_read_ms += overlapping.validator_read_ms;
        self.http_ms = self.http_ms.max(overlapping.http_ms);
        self.body_read_ms = self.body_read_ms.max(overlapping.body_read_ms);
        self.json_decode_ms += overlapping.json_decode_ms;
        self.cache_after_304_ms += overlapping.cache_after_304_ms;
        self.cache_write_dispatch_ms += overlapping.cache_write_dispatch_ms;
        self.body_bytes += overlapping.body_bytes;
    }
}

/// Failure together with the measured work from all attempted metadata sources.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct PackageMetadataFetchError {
    #[source]
    pub error: LpmError,
    pub timings: PackageMetadataFetchTimings,
}

#[derive(Debug)]
pub struct TimedPackageMetadata {
    pub metadata: PackageMetadata,
    pub timings: PackageMetadataFetchTimings,
}

/// Outcome of fetching a full packument for display commands (`lpm info`):
/// either the full document fit under the size cap, or it exceeded the cap so
/// the caller should fall back to the abbreviated packument plus a single
/// resolved version document.
#[derive(Debug)]
pub enum FullPackageMetadataOutcome {
    Full(Box<TimedPackageMetadata>),
    ExceededSizeCap,
}

/// Resolver metadata with independent version and platform-field coverage.
#[derive(Debug)]
pub struct TimedPreferredMetadata {
    pub fetched: TimedPackageMetadata,
    /// False when only manifests selected by a preference are available.
    pub versions_complete: bool,
    /// True when every retained manifest came from a full version document.
    pub platform_metadata_complete: bool,
}

/// Resolver metadata answered by a document or by its stored projection.
#[derive(Debug)]
pub struct TimedPreferredResolution<P> {
    pub metadata: super::ResolutionMetadata<P>,
    pub timings: PackageMetadataFetchTimings,
    /// False when only manifests selected by a preference are available.
    pub versions_complete: bool,
    /// True when every retained manifest came from a full version document.
    pub platform_metadata_complete: bool,
}

impl From<TimedPreferredResolution<super::NoProjection>> for TimedPreferredMetadata {
    fn from(resolution: TimedPreferredResolution<super::NoProjection>) -> Self {
        Self {
            fetched: TimedPackageMetadata {
                metadata: resolution.metadata.into_document(),
                timings: resolution.timings,
            },
            versions_complete: resolution.versions_complete,
            platform_metadata_complete: resolution.platform_metadata_complete,
        }
    }
}

/// Default maximum staleness accepted by `--prefer-offline` metadata lookups.
///
/// Bounded to 24 hours so stale cache reuse never blinds registry takedowns
/// indefinitely while still serving normal offline-preferring workflows without
/// unnecessary revalidation round trips.
pub const DEFAULT_PREFER_OFFLINE_MAX_STALENESS: std::time::Duration =
    std::time::Duration::from_secs(24 * 3600);

/// How old a cached metadata entry may be and still answer a lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MetadataFreshness {
    /// Only while the cache lifetime the registry granted lasts.
    #[default]
    Registry,
    /// Also once that lifetime has passed, while the registry last validated
    /// the entry no longer ago than this.
    ValidatedWithin(std::time::Duration),
}

/// Direct npm package history answered by a document or by its stored projection.
#[derive(Debug)]
pub struct TimedDirectResolution<P> {
    pub metadata: super::ResolutionMetadata<P>,
    /// Slot for writing or upgrading the cached projection bound to this document.
    pub projection_slot: Option<super::ProjectionSlot>,
    pub timings: PackageMetadataFetchTimings,
    /// The answer is an expired cache entry accepted under
    /// [`MetadataFreshness::ValidatedWithin`], not one the registry vouches
    /// for now.
    pub expired_within_window: bool,
}

#[derive(Debug)]
pub struct TimedReleaseTimeMetadata {
    pub metadata: Arc<ReleaseTimeMetadata>,
    pub timings: PackageMetadataFetchTimings,
}

/// Magic-verified cache content: ETag + raw data bytes ready for deserialization.
#[cfg(test)]
pub(super) struct CacheContent {
    pub(super) etag: Option<String>,
    pub(super) fresh_for: std::time::Duration,
    pub(super) data: Vec<u8>,
}

/// Magic-verified cache validator used for conditional metadata requests.
pub(super) struct CacheValidator {
    pub(super) etag: Option<String>,
    pub(super) age_seconds: Option<u64>,
}

pub(super) struct MetadataCacheEntry<T> {
    pub(super) value: T,
    pub(super) etag: Option<String>,
    pub(super) remaining_freshness: std::time::Duration,
}

#[derive(Default)]
pub(super) struct MetadataCacheOperationState {
    pub(super) pending_projections:
        std::collections::HashMap<&'static str, super::projection::PendingProjection>,
}

pub(super) struct MetadataCacheMutation {
    pub(super) revision: std::sync::atomic::AtomicU64,
    pub(super) content_revision: std::sync::atomic::AtomicU64,
    pub(super) completed_revision: std::sync::atomic::AtomicU64,
    pub(super) completed_content_revision: std::sync::atomic::AtomicU64,
    pub(super) published_revision: std::sync::atomic::AtomicU64,
    pub(super) projection_invalidation_epoch: std::sync::atomic::AtomicU64,
    /// Short-lived lock for per-format projection revision counters. Never held
    /// across disk I/O so async callers never block on `operation`. When both
    /// locks are needed, always acquire `operation` before `projection_revisions`.
    pub(super) projection_revisions: std::sync::Mutex<std::collections::HashMap<&'static str, u64>>,
    pub(super) operation: std::sync::Mutex<MetadataCacheOperationState>,
}

impl MetadataCacheMutation {
    pub(super) fn new() -> Self {
        Self {
            revision: std::sync::atomic::AtomicU64::new(0),
            content_revision: std::sync::atomic::AtomicU64::new(0),
            completed_revision: std::sync::atomic::AtomicU64::new(0),
            completed_content_revision: std::sync::atomic::AtomicU64::new(0),
            published_revision: std::sync::atomic::AtomicU64::new(0),
            projection_invalidation_epoch: std::sync::atomic::AtomicU64::new(0),
            projection_revisions: std::sync::Mutex::new(std::collections::HashMap::new()),
            operation: std::sync::Mutex::new(MetadataCacheOperationState::default()),
        }
    }

    pub(super) fn sample_or_bump_projection_revision(
        &self,
        format: &'static str,
        bump: bool,
    ) -> (u64, u64) {
        let mut revisions = self
            .projection_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let epoch = self
            .projection_invalidation_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let rev = if bump {
            let entry = revisions.entry(format).or_insert(0);
            *entry = entry.wrapping_add(1);
            *entry
        } else {
            revisions.get(format).copied().unwrap_or(0)
        };
        (rev, epoch)
    }

    pub(super) fn projection_revision_matches(
        &self,
        format: &'static str,
        expected_revision: u64,
        expected_epoch: u64,
    ) -> bool {
        if self
            .projection_invalidation_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            != expected_epoch
        {
            return false;
        }
        let revisions = self
            .projection_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        revisions.get(format).copied().unwrap_or(0) == expected_revision
    }
}

/// Observability for [`RegistryClient::parallel_fetch_npm_manifests`].
///
/// Surfaced to the BFS walker so `timing.resolve.streaming_bfs` can
/// report adaptive-backoff events without the walker interpreting
/// individual per-request errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FanOutStats {
    /// Concurrency ceiling the call started with (after flooring).
    pub initial_concurrency: usize,
    /// Concurrency ceiling at call completion — lower than `initial` iff
    /// halve-on-429 fired.
    pub final_concurrency: usize,
    /// Number of 429 observations that triggered a pool halving.
    pub halve_events: usize,
}

fn max_concurrent_background_arc_writes() -> usize {
    lpm_common::resources::effective_cpu_count().clamp(8, 16)
}

/// Tracks in-flight asynchronous metadata cache writes without retaining
/// completed `JoinHandle`s across long-lived clients.
pub(super) struct PendingCacheWrites {
    active: std::sync::atomic::AtomicUsize,
    drained: tokio::sync::Notify,
    arc_write_slots: Arc<tokio::sync::Semaphore>,
}

impl Default for PendingCacheWrites {
    fn default() -> Self {
        Self {
            active: std::sync::atomic::AtomicUsize::new(0),
            drained: tokio::sync::Notify::new(),
            arc_write_slots: Arc::new(tokio::sync::Semaphore::new(
                max_concurrent_background_arc_writes(),
            )),
        }
    }
}

pub(super) struct PendingCacheWriteGuard {
    tracker: Arc<PendingCacheWrites>,
}

impl PendingCacheWrites {
    pub(super) fn enter(self: &Arc<Self>) -> PendingCacheWriteGuard {
        self.active
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        PendingCacheWriteGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(super) fn arc_write_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.arc_write_slots)
    }

    pub(super) async fn flush(&self) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(std::sync::atomic::Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for PendingCacheWriteGuard {
    fn drop(&mut self) {
        if self
            .tracker
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.tracker.drained.notify_waiters();
        }
    }
}

pub(super) struct WeakEntryMap<K, V> {
    entries: HashMap<K, std::sync::Weak<V>>,
    prune_at: usize,
    misses_since_prune: usize,
    #[cfg(test)]
    prune_count: usize,
}

impl<K, V> WeakEntryMap<K, V>
where
    K: Eq + std::hash::Hash,
{
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            prune_at: 64,
            misses_since_prune: 0,
            #[cfg(test)]
            prune_count: 0,
        }
    }

    pub(super) fn get_or_insert<Q>(&mut self, key: &Q, create: impl FnOnce() -> Arc<V>) -> Arc<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ToOwned<Owned = K> + ?Sized,
    {
        if let Some(existing) = self.entries.get(key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        if self.entries.len() >= self.prune_at || self.misses_since_prune >= self.prune_at {
            self.entries.retain(|_, weak| weak.strong_count() > 0);
            self.misses_since_prune = 0;
            self.prune_at = self.entries.len().saturating_mul(2).max(64);
            if self.entries.capacity() > self.prune_at.saturating_mul(4) {
                self.entries.shrink_to(self.prune_at);
            }
            #[cfg(test)]
            {
                self.prune_count += 1;
            }
        }
        self.misses_since_prune = self.misses_since_prune.saturating_add(1);
        let value = create();
        self.entries.insert(key.to_owned(), Arc::downgrade(&value));
        value
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn insert(&mut self, key: K, value: std::sync::Weak<V>) {
        self.entries.insert(key, value);
    }

    #[cfg(test)]
    pub(super) fn prune_count(&self) -> usize {
        self.prune_count
    }
}

pub(super) const SELECTIVE_RAW_BODY_MAX_ENTRIES: usize = 8;
pub(super) const SELECTIVE_RAW_BODY_MAX_BYTES: usize = 8 * 1024 * 1024;

pub(super) struct SelectiveRawBodyEntry {
    pub(super) complete_key: String,
    pub(super) etag: Option<String>,
    pub(super) directive: super::cache::MetadataCacheDirective,
    pub(super) expires_at: std::time::Instant,
    pub(super) bytes: Arc<[u8]>,
}

/// Bounded in-process FIFO buffer holding the raw packument bytes of a recent
/// selective range decode (`>= 256 KiB` and `<= 8 MiB`) so a second range
/// spelling on the same package escalates to complete history from RAM with
/// zero second HTTP GET.
#[derive(Default)]
pub(super) struct SelectiveRawBodyCache {
    entries: std::collections::VecDeque<SelectiveRawBodyEntry>,
    total_bytes: usize,
}

impl SelectiveRawBodyCache {
    pub(super) fn insert(&mut self, entry: SelectiveRawBodyEntry) {
        let len = entry.bytes.len();
        if len > SELECTIVE_RAW_BODY_MAX_BYTES {
            return;
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|existing| existing.complete_key == entry.complete_key)
            && let Some(removed) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
        }
        while self.entries.len() >= SELECTIVE_RAW_BODY_MAX_ENTRIES
            || self.total_bytes.saturating_add(len) > SELECTIVE_RAW_BODY_MAX_BYTES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.push_back(entry);
    }

    pub(super) fn take(&mut self, complete_key: &str) -> Option<SelectiveRawBodyEntry> {
        let pos = self
            .entries
            .iter()
            .position(|entry| entry.complete_key == complete_key)?;
        let entry = self.entries.remove(pos)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes.len());
        (entry.expires_at > std::time::Instant::now()).then_some(entry)
    }

    pub(super) fn evict(&mut self, complete_key: &str) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.complete_key == complete_key)
            && let Some(removed) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[cfg(test)]
    pub(super) fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

pub(super) struct ResolvedNpmInstallFallback {
    pub(super) auth: crate::npmrc::RegistryAuth,
    pub(super) source: lpm_auth::NpmInstallFallbackSource,
}

pub(super) type NpmFallbackPostureEntry =
    (Arc<crate::npmrc::NpmrcConfig>, Arc<NpmInstallAuthFallback>);
pub(super) type NpmFallbackPostureCache = Arc<std::sync::Mutex<Vec<NpmFallbackPostureEntry>>>;

#[derive(Default)]
pub(super) struct NpmInstallAuthFallback {
    pub(super) credential: tokio::sync::OnceCell<Option<ResolvedNpmInstallFallback>>,
    pub(super) credential_rejected_401: std::sync::atomic::AtomicBool,
    pub(super) memoized_scopes: std::sync::RwLock<std::collections::HashSet<String>>,
    pub(super) rejected_scopes: std::sync::RwLock<std::collections::HashSet<String>>,
    pub(super) persisted_marker_cache: std::sync::RwLock<HashMap<String, bool>>,
    /// 0 = unchecked, 1 = `npm-private-scopes/` absent, 2 = present.
    pub(super) persisted_dir_state: std::sync::atomic::AtomicU8,
    /// Effective `.npmrc` config wired by the command's `RouteTable`, used to
    /// check whether `env:NPM_TOKEN` is exclusively bound to a non-npmjs host
    /// even when the command targets a directory other than process CWD.
    pub(super) npmrc_config: std::sync::RwLock<Option<Arc<crate::npmrc::NpmrcConfig>>>,
    #[cfg(test)]
    pub(super) test_override:
        std::sync::Mutex<Option<Option<(String, lpm_auth::NpmInstallFallbackSource)>>>,
    #[cfg(test)]
    pub(super) allow_test_loopback: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(super) resolve_attempts: std::sync::atomic::AtomicUsize,
}

/// Client for communicating with the LPM registry.
pub struct RegistryClient {
    /// Bundle of HTTP clients keyed by origin. Default client + eager +
    /// lazy per-origin clients all live behind one `Arc<HttpClients>` so
    /// cloning the registry client is one ref-bump and per-origin pool
    /// fragmentation is contained.
    pub(super) http: Arc<HttpClients>,
    /// Base URL of the LPM registry (default: https://lpm.dev).
    pub(super) base_url: String,
    /// Pre-parsed `base_url` to avoid re-parsing on every request and redirect hop.
    pub(super) base_url_parsed: Option<reqwest::Url>,
    /// Base URL of the direct npm registry fallback.
    pub(super) npm_registry_url: String,
    /// Pre-parsed `npm_registry_url` to avoid re-parsing on every request.
    pub(super) npm_registry_url_parsed: Option<reqwest::Url>,
    /// Origin that serves requests addressed to `npm_registry_url`, which
    /// keeps its identity in lockfiles and routing.
    pub(super) npm_transport_url: Option<String>,
    /// Bearer token for authenticated requests. None for anonymous.
    /// Wrapped in `SecretString` to prevent accidental logging/display (S5).
    pub(super) token: Option<SecretString>,
    /// Path to the metadata cache directory. None disables caching.
    pub(super) cache_dir: Option<std::path::PathBuf>,
    /// Count + waiter notification for in-flight `spawn_blocking` cache writes.
    pub(super) pending_cache_writes: Arc<PendingCacheWrites>,
    /// Byte budget held by queued asynchronous metadata-cache buffers.
    /// Cache writes are best-effort and are skipped when a cold metadata
    /// burst would exceed this bound.
    pub(super) pending_cache_write_bytes: Arc<tokio::sync::Semaphore>,
    pub(super) metadata_cache_mutations:
        Arc<std::sync::Mutex<WeakEntryMap<std::path::PathBuf, MetadataCacheMutation>>>,
    /// Optional command-scoped immutable packument cache. Recursive
    /// workspace installs enable it on client clones so independent
    /// importer resolvers can reuse one parsed registry response without
    /// sharing resolver state.
    pub(super) history_cache: Arc<super::history_cache::HistoryCache>,
    pub(super) selective_raw_bodies: Arc<std::sync::Mutex<SelectiveRawBodyCache>>,
    pub(super) metadata_memory_cache: Option<MetadataMemoryCache>,
    pub(super) release_time_memory_cache: Option<ReleaseTimeMemoryCache>,
    pub(super) metadata_route_overrides: Option<MetadataRouteOverrides>,
    pub(super) metadata_command_cache_policies: Option<MetadataCommandCachePolicies>,
    /// When set, `write_metadata_cache` runs the file write inline on the
    /// calling thread instead of spawning it onto
    /// `tokio::task::spawn_blocking`. Used by mock-server tests where
    /// "first fetch caches; second fetch is a hit" is the unit being
    /// verified — those tests would otherwise race the spawned write
    /// against the next read. Off by default; production never sets it.
    pub(super) synchronous_cache_writes: bool,
    /// Allow insecure HTTP connections to non-localhost registries (--insecure flag).
    pub(super) allow_insecure: bool,
    /// Shared `SessionManager` for lazy-refresh-aware request auth.
    /// Stored here so that per-method `AuthPosture` plumbing can fetch
    /// the current token / trigger silent refresh without the caller
    /// threading a session in.
    pub(super) session: Option<Arc<SessionManager>>,
    pub(super) package_read_recovery: Arc<tokio::sync::Mutex<bool>>,
    /// The CI job's OIDC identity, exchanged for a read token when a package
    /// read is refused while the job has no credential of its own.
    pub(super) ci_read: Option<Arc<super::ci_read::CiReadCredential>>,
    /// Process-local cache for registry package-signing keys, keyed by
    /// registry URL plus auth/mTLS principal.
    pub(super) registry_signing_keys_cache: RegistrySigningKeysCache,
    /// Precomputed ASCII-serialized origin of `base_url`.
    /// Avoids re-parsing + re-allocating on every `is_configured_origin` call.
    pub(super) base_url_origin: String,
    /// Precomputed ASCII-serialized origin of `npm_registry_url`.
    pub(super) npm_registry_url_origin: String,
    /// Whether Worker-routed metadata requests should ask reqwest for HTTP/3.
    pub(super) worker_metadata_http3_enabled: bool,
    /// Lazily-built HTTP/3-capable client for Worker-routed metadata.
    pub(super) worker_metadata_http3_client: Arc<tokio::sync::Mutex<Option<reqwest::Client>>>,
    /// Bounded staleness window for `--prefer-offline` `UseFresh` metadata reads.
    /// `Revalidate` / `Reload` requests and security gates always bypass this.
    pub(super) prefer_offline_max_staleness: Option<std::time::Duration>,
    /// Treat disk metadata cache TTLs as expired on read so conditional
    /// revalidation (ETag / If-Modified-Since) always runs while keeping
    /// disk cache writes enabled.
    pub(super) force_revalidate_metadata: bool,
    /// Shared command-scoped fallback credential and private-scope cache for
    /// anonymous-first scoped npm reads against `https://registry.npmjs.org`.
    pub(super) npm_install_auth_fallback: Arc<NpmInstallAuthFallback>,
    /// Shared posture-keyed fallback states so sibling clones with equivalent
    /// `.npmrc` `NPM_TOKEN` host-binding posture reuse one fallback state even
    /// when no workspace resolution coordinator is active.
    pub(super) npm_fallback_by_posture: NpmFallbackPostureCache,
    /// Whether anonymous-first npm fallback credentials may be consulted.
    /// Disabled by `clone_anonymous()`.
    pub(super) allow_npm_install_fallback: bool,
}

// ============================================================================
// Per-origin HTTP client cache
// ============================================================================

/// Lazily-constructed HTTP client pools backed by pre-validated TLS roots and
/// optional client identity. Each pool slot initializes on first use via
/// `OnceLock`, avoiding upfront construction of unused pools and lanes while
/// preserving pointer stability for `for_url_no_build`.
pub(super) struct LazyTlsClientSet {
    pub(super) connect_timeout: Duration,
    pub(super) read_timeout: Duration,
    pub(super) roots: super::config::TrustedRoots,
    pub(super) strict_ssl_false: bool,
    pub(super) has_extra_roots: bool,
    pub(super) identity: Option<reqwest::Identity>,
    pub(super) client: std::sync::OnceLock<reqwest::Client>,
    pub(super) policy_metadata_lanes:
        std::sync::OnceLock<Arc<[std::sync::OnceLock<reqwest::Client>]>>,
    pub(super) request_lanes: std::sync::OnceLock<Arc<[std::sync::OnceLock<reqwest::Client>]>>,
    pub(super) transfer_client: std::sync::OnceLock<reqwest::Client>,
    pub(super) firewall_client: super::http::FirewallClientSlot,
}

impl LazyTlsClientSet {
    fn build(&self, pool: super::http::ClientPool) -> reqwest::Client {
        let build = || {
            RegistryClient::build_prepared_tls_pool_client(self, pool)
                .expect("pre-validated TLS configuration never fails to build")
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(build)
            }
            _ => build(),
        }
    }

    pub(super) fn general(&self) -> &reqwest::Client {
        self.client
            .get_or_init(|| self.build(super::http::ClientPool::General))
    }

    pub(super) fn select(&self, pool: super::http::ClientPool) -> reqwest::Client {
        match pool {
            super::http::ClientPool::General => self.general().clone(),
            super::http::ClientPool::PolicyMetadata(lane) => {
                let lanes = self.policy_metadata_lanes.get_or_init(|| {
                    let count = super::http::policy_metadata_lane_count(
                        std::env::var("LPM_HTTP").ok().as_deref(),
                    );
                    (0..count)
                        .map(|_| std::sync::OnceLock::new())
                        .collect::<Vec<_>>()
                        .into()
                });
                lanes[lane % lanes.len()]
                    .get_or_init(|| self.build(super::http::ClientPool::PolicyMetadata(lane)))
                    .clone()
            }
            super::http::ClientPool::ManualRedirect(lane) => {
                let lanes = self.request_lanes.get_or_init(|| {
                    let count =
                        super::http::request_lane_count(std::env::var("LPM_HTTP").ok().as_deref());
                    (0..count)
                        .map(|_| std::sync::OnceLock::new())
                        .collect::<Vec<_>>()
                        .into()
                });
                lanes[lane % lanes.len()]
                    .get_or_init(|| self.build(super::http::ClientPool::ManualRedirect(lane)))
                    .clone()
            }
            super::http::ClientPool::Transfer => self
                .transfer_client
                .get_or_init(|| self.build(super::http::ClientPool::Transfer))
                .clone(),
            super::http::ClientPool::Firewall(generation) => {
                self.firewall_client.get_or_build(generation, || {
                    self.build(super::http::ClientPool::Firewall(generation))
                })
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_general_built(&self) -> bool {
        self.client.get().is_some()
    }

    #[cfg(test)]
    pub(super) fn built_pool_count(&self) -> usize {
        let mut count = usize::from(self.client.get().is_some())
            + usize::from(self.transfer_client.get().is_some())
            + usize::from(self.firewall_client.is_built());
        if let Some(lanes) = self.policy_metadata_lanes.get() {
            count += lanes.iter().filter(|slot| slot.get().is_some()).count();
        }
        if let Some(lanes) = self.request_lanes.get() {
            count += lanes.iter().filter(|slot| slot.get().is_some()).count();
        }
        count
    }
}

pub(super) enum CachedClientKind {
    #[cfg(test)]
    Eager(Box<super::http::HttpClientSet>),
    Lazy(Box<LazyTlsClientSet>),
}

/// Configuration-equivalent HTTP client pools paired with an opaque
/// fingerprint of their TLS identity.
///
/// `identity_fp` is `Some(<16-hex>)` when the client uses a client
/// certificate (per-origin or global) and `None` for clients with no
/// mTLS identity. The fingerprint feeds the metadata cache key via
/// [`principal_fingerprint`] so a re-issued or rotated client cert
/// invalidates the cache cleanly — same URL + same auth + new
/// identity = different cache namespace.
#[derive(Clone)]
pub(super) struct CachedClient {
    inner: Arc<CachedClientKind>,
    pub(super) identity_fp: Option<Arc<str>>,
}

impl CachedClient {
    #[cfg(test)]
    pub(super) fn from_eager(
        set: super::http::HttpClientSet,
        identity_fp: Option<Arc<str>>,
    ) -> Self {
        Self {
            inner: Arc::new(CachedClientKind::Eager(Box::new(set))),
            identity_fp,
        }
    }

    pub(super) fn from_lazy(set: LazyTlsClientSet, identity_fp: Option<Arc<str>>) -> Self {
        Self {
            inner: Arc::new(CachedClientKind::Lazy(Box::new(set))),
            identity_fp,
        }
    }

    pub(super) fn general(&self) -> &reqwest::Client {
        match self.inner.as_ref() {
            #[cfg(test)]
            CachedClientKind::Eager(set) => &set.client,
            CachedClientKind::Lazy(lazy) => lazy.general(),
        }
    }

    pub(super) fn select(&self, pool: super::http::ClientPool) -> reqwest::Client {
        match self.inner.as_ref() {
            #[cfg(test)]
            CachedClientKind::Eager(set) => match pool {
                super::http::ClientPool::General => set.client.clone(),
                super::http::ClientPool::PolicyMetadata(lane) => {
                    set.policy_metadata_lanes[lane % set.policy_metadata_lanes.len()].clone()
                }
                super::http::ClientPool::ManualRedirect(lane) => {
                    set.request_lanes[lane % set.request_lanes.len()].clone()
                }
                super::http::ClientPool::Transfer => set.transfer_client.clone(),
                super::http::ClientPool::Firewall(_) => set.request_lanes[0].clone(),
            },
            CachedClientKind::Lazy(lazy) => lazy.select(pool),
        }
    }

    #[cfg(test)]
    pub(super) fn is_general_built(&self) -> bool {
        match self.inner.as_ref() {
            CachedClientKind::Eager(_) => true,
            CachedClientKind::Lazy(lazy) => lazy.is_general_built(),
        }
    }

    #[cfg(test)]
    pub(super) fn built_pool_count(&self) -> usize {
        match self.inner.as_ref() {
            CachedClientKind::Eager(set) => {
                2 + set.policy_metadata_lanes.len() + set.request_lanes.len()
            }
            CachedClientKind::Lazy(lazy) => lazy.built_pool_count(),
        }
    }
}

/// The client set for origins without TLS configuration of their own. A
/// registry client without TLS overrides builds only the exact client pool
/// each request uses, so short or single-RPC commands do not construct all
/// HTTP clients up front.
pub(super) struct LazyDefaultClient {
    proxy_warning: std::sync::Once,
    client: std::sync::OnceLock<reqwest::Client>,
    policy_metadata_lanes: std::sync::OnceLock<Arc<[std::sync::OnceLock<reqwest::Client>]>>,
    request_lanes: std::sync::OnceLock<Arc<[std::sync::OnceLock<reqwest::Client>]>>,
    transfer_client: std::sync::OnceLock<reqwest::Client>,
    firewall_client: super::http::FirewallClientSlot,
}

impl LazyDefaultClient {
    fn new() -> Self {
        Self {
            proxy_warning: std::sync::Once::new(),
            client: std::sync::OnceLock::new(),
            policy_metadata_lanes: std::sync::OnceLock::new(),
            request_lanes: std::sync::OnceLock::new(),
            transfer_client: std::sync::OnceLock::new(),
            firewall_client: super::http::FirewallClientSlot::default(),
        }
    }

    fn build(&self, pool: super::http::ClientPool) -> reqwest::Client {
        self.proxy_warning
            .call_once(RegistryClient::warn_env_proxy_if_set);
        RegistryClient::build_default_pool_client(pool)
    }

    fn general(&self) -> &reqwest::Client {
        self.client
            .get_or_init(|| self.build(super::http::ClientPool::General))
    }

    fn select(&self, pool: super::http::ClientPool) -> reqwest::Client {
        match pool {
            super::http::ClientPool::General => self.general().clone(),
            super::http::ClientPool::PolicyMetadata(lane) => {
                let lanes = self.policy_metadata_lanes.get_or_init(|| {
                    let count = super::http::policy_metadata_lane_count(
                        std::env::var("LPM_HTTP").ok().as_deref(),
                    );
                    (0..count)
                        .map(|_| std::sync::OnceLock::new())
                        .collect::<Vec<_>>()
                        .into()
                });
                lanes[lane % lanes.len()]
                    .get_or_init(|| self.build(super::http::ClientPool::PolicyMetadata(lane)))
                    .clone()
            }
            super::http::ClientPool::ManualRedirect(lane) => {
                let lanes = self.request_lanes.get_or_init(|| {
                    let count =
                        super::http::request_lane_count(std::env::var("LPM_HTTP").ok().as_deref());
                    (0..count)
                        .map(|_| std::sync::OnceLock::new())
                        .collect::<Vec<_>>()
                        .into()
                });
                lanes[lane % lanes.len()]
                    .get_or_init(|| self.build(super::http::ClientPool::ManualRedirect(lane)))
                    .clone()
            }
            super::http::ClientPool::Transfer => self
                .transfer_client
                .get_or_init(|| self.build(super::http::ClientPool::Transfer))
                .clone(),
            super::http::ClientPool::Firewall(generation) => {
                self.firewall_client.get_or_build(generation, || {
                    self.build(super::http::ClientPool::Firewall(generation))
                })
            }
        }
    }

    #[cfg(test)]
    fn is_built(&self) -> bool {
        self.client.get().is_some()
            || self
                .policy_metadata_lanes
                .get()
                .is_some_and(|lanes| lanes.iter().any(|slot| slot.get().is_some()))
            || self.transfer_client.get().is_some()
            || self.firewall_client.is_built()
            || self
                .request_lanes
                .get()
                .is_some_and(|lanes| lanes.iter().any(|slot| slot.get().is_some()))
    }
}

pub(super) enum DefaultClient {
    Built(Box<CachedClient>),
    Lazy(Box<LazyDefaultClient>),
}

impl DefaultClient {
    pub(super) fn built(client: CachedClient) -> Self {
        Self::Built(Box::new(client))
    }

    pub(super) fn on_first_use() -> Self {
        Self::Lazy(Box::new(LazyDefaultClient::new()))
    }

    pub(super) fn general(&self) -> &reqwest::Client {
        match self {
            Self::Built(client) => client.general(),
            Self::Lazy(lazy) => lazy.general(),
        }
    }

    pub(super) fn select(&self, pool: super::http::ClientPool) -> reqwest::Client {
        match self {
            Self::Built(client) => client.select(pool),
            Self::Lazy(lazy) => lazy.select(pool),
        }
    }

    pub(super) fn extra_root_cert_count(&self) -> Option<usize> {
        match self {
            Self::Built(client) => match client.inner.as_ref() {
                #[cfg(test)]
                CachedClientKind::Eager(_) => None,
                CachedClientKind::Lazy(lazy) => Some(lazy.roots.extra_cert_count()),
            },
            Self::Lazy(_) => None,
        }
    }

    /// The identity fingerprint, without building a client set that would
    /// carry none.
    pub(super) fn identity_fp(&self) -> Option<&str> {
        match self {
            Self::Built(client) => client.identity_fp.as_deref(),
            Self::Lazy(_) => None,
        }
    }

    #[cfg(test)]
    pub(super) fn is_built(&self) -> bool {
        match self {
            Self::Built(client) => client.built_pool_count() > 0,
            Self::Lazy(lazy) => lazy.is_built(),
        }
    }

    #[cfg(test)]
    pub(super) fn is_general_built(&self) -> bool {
        match self {
            Self::Built(client) => client.is_general_built(),
            Self::Lazy(lazy) => lazy.client.get().is_some(),
        }
    }

    #[cfg(test)]
    pub(super) fn built_pool_count(&self) -> usize {
        match self {
            Self::Built(client) => client.built_pool_count(),
            Self::Lazy(lazy) => {
                let mut count = usize::from(lazy.client.get().is_some())
                    + usize::from(lazy.transfer_client.get().is_some());
                if let Some(lanes) = lazy.policy_metadata_lanes.get() {
                    count += lanes.iter().filter(|slot| slot.get().is_some()).count();
                }
                if let Some(lanes) = lazy.request_lanes.get() {
                    count += lanes.iter().filter(|slot| slot.get().is_some()).count();
                }
                count
            }
        }
    }
}

#[cfg(test)]
mod lazy_default_client_tests {
    use super::*;

    #[test]
    fn lazy_default_client_builds_only_the_requested_pool() {
        let default = DefaultClient::on_first_use();
        assert!(!default.is_built());

        let _ = default.select(super::super::http::ClientPool::General);
        assert!(default.is_built());
        let DefaultClient::Lazy(lazy) = &default else {
            panic!("expected lazy default client");
        };
        assert!(lazy.client.get().is_some());
        assert!(lazy.policy_metadata_lanes.get().is_none());
        assert!(lazy.request_lanes.get().is_none());
        assert!(lazy.transfer_client.get().is_none());

        let _ = default.select(super::super::http::ClientPool::ManualRedirect(0));
        let lanes = lazy.request_lanes.get().expect("request lanes initialized");
        let built_lanes = lanes.iter().filter(|slot| slot.get().is_some()).count();
        assert_eq!(built_lanes, 1);
        assert!(lazy.policy_metadata_lanes.get().is_none());
        assert!(lazy.transfer_client.get().is_none());

        let _ = default.select(super::super::http::ClientPool::PolicyMetadata(0));
        let policy_lanes = lazy
            .policy_metadata_lanes
            .get()
            .expect("policy metadata lanes initialized");
        let built_policy_lanes = policy_lanes
            .iter()
            .filter(|slot| slot.get().is_some())
            .count();
        assert_eq!(built_policy_lanes, 1);
        let _ = default.select(super::super::http::ClientPool::PolicyMetadata(1));
        if policy_lanes.len() > 1 {
            let built_policy_lanes = policy_lanes
                .iter()
                .filter(|slot| slot.get().is_some())
                .count();
            assert_eq!(built_policy_lanes, 2);
        }
    }

    #[test]
    fn weak_entry_map_prunes_dead_entries_after_burst_during_in_place_reuse() {
        let mut map: WeakEntryMap<String, usize> = WeakEntryMap::new();
        {
            let mut live = Vec::with_capacity(200);
            for i in 0..200 {
                live.push(map.get_or_insert(&format!("burst-{i}"), || Arc::new(i)));
            }
            assert_eq!(map.len(), 200);
        }
        // All 200 burst entries are now dead, while `prune_at` is elevated above 200.
        // Repeatedly replacing a small set of keys in-place must still trigger pruning.
        for round in 0..300 {
            let key = format!("burst-{}", round % 4);
            let _ = map.get_or_insert(&key, || Arc::new(round));
        }
        assert!(
            map.len() <= 64,
            "dead burst keys must be pruned during repeated in-place reuse (remaining={})",
            map.len()
        );
    }
}

pub(super) struct LazyIdentityMaterial {
    pub(super) cert_pem: Arc<Vec<u8>>,
    pub(super) fingerprint: Arc<str>,
}

pub(super) struct LazyIdentityCert {
    pub(super) certfile: crate::npmrc::TaggedPath,
    pub(super) material: std::sync::OnceLock<Result<LazyIdentityMaterial, Arc<str>>>,
}

/// Bundle of HTTP clients keyed by origin. One [`RegistryClient`] holds
/// one of these via `Arc<>` so the per-origin clients survive
/// `clone_with_config` and ride along every request the
/// resolver/installer issues.
///
/// **Three tiers:**
///
/// 1. `default` — used for any origin not in `eager` or `lazy`. Built
///    with the global TLS surface (extra_roots, global identity,
///    strict_ssl).
/// 2. `eager` — pre-built clients for origins this invocation provably
///    reaches. Computed by T4's effective_registry_origins from the
///    explicit top-level request set + the route table. Read-only
///    after `with_tls_overrides_for` returns; lookups don't lock.
/// 3. `lazy` — clients built on first request to a previously-unseen
///    origin (tarball CDN that differs from the metadata host, etc.).
///    A per-origin async cell provides single-flight without serializing
///    independent origins.
///
/// Explicit non-default ports are separate origins. A portless npmrc
/// key never widens TLS state to an explicitly different port.
pub struct HttpClients {
    pub(super) default: DefaultClient,
    pub(super) eager: HashMap<OriginKey, CachedClient>,
    pub(super) lazy: HashMap<OriginKey, tokio::sync::OnceCell<Result<CachedClient, Arc<str>>>>,
    pub(super) built_client_sets: std::sync::atomic::AtomicUsize,
    /// Snapshot of the TLS overrides used to build `default` and
    /// `eager`. Held here so lazy builds can construct matching
    /// per-origin clients on demand.
    pub(super) tls_overrides: Arc<TlsOverrides>,
    /// Shared passphrase provider — one instance across all per-origin
    /// builds (eager + lazy). The inner `PassphraseCache` memoizes
    /// across calls; a fresh provider per build would defeat it.
    pub(super) passphrase: Arc<dyn PassphraseProvider>,
    /// Reusable global identity for per-origin clients that inherit it.
    pub(super) global_identity: Option<Arc<LoadedIdentity>>,
    pub(super) tls_material_budget: Arc<TlsMaterialBudget>,
    pub(super) per_origin_identity_certs: HashMap<OriginKey, LazyIdentityCert>,
    pub(super) next_request_lane: std::sync::atomic::AtomicUsize,
    pub(super) next_policy_metadata_lane: std::sync::atomic::AtomicUsize,
    pub(super) firewall_connection: super::http::FirewallConnection,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn default_client_initializes_inside_tokio_local_set_without_panicking() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let client = LazyDefaultClient::new();
                let _ = client.select(super::super::http::ClientPool::ManualRedirect(0));
            })
            .await;
    }
}
