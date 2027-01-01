use super::edge::process_edge_with_preferred;
use super::manifest::{
    ExactLaneOptions, ExactMetadataFetchOutcome, FetchResult, FetchedMetadata,
    MetadataFetchCompletion, MetadataFetchKey, StaleSeedView,
    cached_manifest_from_importer_or_facts, complete_metadata_fetch,
    ensure_policy_metadata_for_cached_manifest, exact_document_lane_eligible,
    exact_metadata_fast_path_eligible, fetch_metadata_for_resolver_with_permit,
    fetch_metadata_for_resolver_with_permit_and_exact,
    fetch_metadata_for_resolver_with_trace_detail, fetch_preferred_metadata_for_resolver,
    fetch_preferred_prefetch_metadata_for_resolver, fetched_metadata_from_arc,
    hydrate_cached_manifest_for_edge, parse_borrowed_fetched_metadata,
    parse_cached_metadata_for_resolver, parse_fetched_metadata, parse_partial_fetched_metadata,
    peer_manifest_with_current_tags, publish_direct_base_fact, read_stale_seed_view,
    reads_public_npm, registry_fetch_error, stale_seed_dependencies,
    try_fetch_exact_metadata_for_resolver,
};
use super::peer::{
    declared_roots, drain_peer_requirements_one_pass, pick_peer_prefetch_candidates_from,
    rebind_deferred_optional_peers, root_provides_peer,
};
use super::peer_scope::split_peer_context_nodes;
use super::prelude::*;
use super::state::{PendingRootConstraints, ResolveState, selected_package_cardinality};
use super::tree_policy::{TreeManifestProvider, preferred_tree_compatible_version_for_edge};
use super::types::{Edge, PeerRequirement};
use crate::resolve::SelectedPackageEvent;
use futures::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tracing::Instrument as _;

const EXACT_DOCUMENT_CONCURRENCY_MULTIPLIER: usize = 4;
const MAX_EXACT_DOCUMENT_CONCURRENCY: usize = 96;
const REVALIDATION_CONCURRENCY_MULTIPLIER: usize = 4;
const MAX_REVALIDATION_CONCURRENCY: usize = 128;

/// Concurrent revalidations of expired cache entries for a packument limit.
/// Most are answered 304 or with a small `/latest` document, and the
/// registry client bounds the memory of any large body itself.
fn revalidation_limit(limit: usize) -> usize {
    limit
        .saturating_mul(REVALIDATION_CONCURRENCY_MULTIPLIER)
        .clamp(1, MAX_REVALIDATION_CONCURRENCY)
}

/// Command-scoped permit pool shared by importer-local resolver passes.
#[derive(Clone)]
pub struct SharedMetadataConcurrency {
    semaphore: Arc<tokio::sync::Semaphore>,
    exact_document_semaphore: Arc<tokio::sync::Semaphore>,
    policy_semaphore: Arc<tokio::sync::Semaphore>,
    revalidation_semaphore: Arc<tokio::sync::Semaphore>,
    limit: usize,
    exact_document_limit: usize,
}

impl SharedMetadataConcurrency {
    /// Creates a metadata permit pool with at least one permit.
    pub fn new(limit: usize) -> Self {
        let limit = limit.clamp(1, crate::MAX_NPM_FANOUT);
        let exact_document_limit = limit
            .saturating_mul(EXACT_DOCUMENT_CONCURRENCY_MULTIPLIER)
            .min(MAX_EXACT_DOCUMENT_CONCURRENCY);
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(limit)),
            exact_document_semaphore: Arc::new(tokio::sync::Semaphore::new(exact_document_limit)),
            policy_semaphore: Arc::new(tokio::sync::Semaphore::new(24)),
            revalidation_semaphore: Arc::new(tokio::sync::Semaphore::new(revalidation_limit(
                limit,
            ))),
            limit,
            exact_document_limit,
        }
    }

    /// Returns the maximum number of concurrent packument requests.
    #[inline]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Returns the maximum number of concurrent exact-version documents.
    #[inline]
    pub fn exact_document_limit(&self) -> usize {
        self.exact_document_limit
    }

    /// Returns whether two handles control the same permit pool.
    #[inline]
    pub fn shares_pool_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.semaphore, &other.semaphore)
            && Arc::ptr_eq(
                &self.exact_document_semaphore,
                &other.exact_document_semaphore,
            )
            && Arc::ptr_eq(&self.policy_semaphore, &other.policy_semaphore)
            && Arc::ptr_eq(&self.revalidation_semaphore, &other.revalidation_semaphore)
    }

    fn semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.semaphore)
    }

    fn exact_document_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.exact_document_semaphore)
    }

    fn policy_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.policy_semaphore)
    }

    fn revalidation_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.revalidation_semaphore)
    }
}

#[cfg(test)]
mod shared_metadata_concurrency_tests {
    use super::*;

    #[test]
    fn stale_cache_revalidations_are_capped_at_128_whatever_the_packument_limit() {
        assert_eq!(revalidation_limit(1), 4);
        assert_eq!(revalidation_limit(8), 32);
        assert_eq!(revalidation_limit(crate::DEFAULT_NPM_FANOUT), 128);
        assert_eq!(revalidation_limit(crate::MAX_NPM_FANOUT), 128);
    }

    #[test]
    fn metadata_permit_pool_caps_untrusted_limits() {
        let concurrency = SharedMetadataConcurrency::new(usize::MAX);

        assert_eq!(concurrency.limit(), crate::MAX_NPM_FANOUT);
        assert_eq!(
            concurrency.exact_document_limit(),
            MAX_EXACT_DOCUMENT_CONCURRENCY
        );
    }

    #[test]
    fn exact_documents_use_a_wider_bounded_permit_pool() {
        let concurrency = SharedMetadataConcurrency::new(8);

        assert_eq!(concurrency.limit(), 8);
        assert_eq!(concurrency.exact_document_limit(), 32);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cloned_handles_enforce_one_global_permit_limit() {
        let concurrency = SharedMetadataConcurrency::new(2);
        let other_importer = concurrency.clone();
        let first = concurrency.semaphore().acquire_owned().await.unwrap();
        let second = other_importer.semaphore().acquire_owned().await.unwrap();

        let third = concurrency.semaphore().try_acquire_owned();

        assert!(matches!(
            third,
            Err(tokio::sync::TryAcquireError::NoPermits)
        ));
        drop((first, second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_memory_cache_hit_completes_without_metadata_permit() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let package = "shared-memory-cache";
        Mock::given(method("GET"))
            .and(path(format!("/{package}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": package,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/shared-memory-cache.tgz",
                            "integrity": "sha512-shared-memory-cache"
                        },
                        "dependencies": {}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None)
                .clone_with_metadata_memory_cache(),
        );
        client.get_npm_metadata_direct(package).await.unwrap();
        let metadata_sem = Arc::new(tokio::sync::Semaphore::new(0));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut jobs =
            MetadataFetchScheduler::new(Arc::clone(&metadata_sem), Arc::clone(&metadata_sem));

        spawn_metadata_fetch_job(
            &mut jobs,
            &dispatch,
            CanonicalKey::npm(package),
            None,
            false,
        );
        let (_, result) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            jobs.join_next()
                .await
                .expect("metadata job")
                .expect("metadata task")
        })
        .await
        .expect("memory-cache hit should not wait for a permit");

        assert!(result.is_ok());
        assert_eq!(telemetry.semaphore_wait_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn worker_memory_cache_hit_completes_without_metadata_permit() {
        let package = "@lpm.dev/shared-memory-cache";
        let metadata = Arc::new(
            serde_json::from_value(serde_json::json!({
                "name": package,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/shared-memory-cache.tgz",
                            "integrity": "sha512-shared-memory-cache"
                        },
                        "dependencies": {}
                    }
                }
            }))
            .unwrap(),
        );
        let client = Arc::new(
            RegistryClient::new()
                .with_cache_dir(None)
                .clone_with_metadata_memory_cache(),
        );
        assert!(client.seed_metadata_for_command(package, &UpstreamRoute::LpmWorker, metadata,));
        let metadata_sem = Arc::new(tokio::sync::Semaphore::new(0));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Proxy);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut jobs =
            MetadataFetchScheduler::new(Arc::clone(&metadata_sem), Arc::clone(&metadata_sem));

        spawn_metadata_fetch_job(
            &mut jobs,
            &dispatch,
            CanonicalKey::npm(package),
            None,
            false,
        );
        let (_, result) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            jobs.join_next()
                .await
                .expect("metadata job")
                .expect("metadata task")
        })
        .await
        .expect("memory-cache hit should not wait for a permit");

        assert!(result.is_ok());
        assert_eq!(telemetry.semaphore_wait_count.load(Ordering::Relaxed), 0);
    }
}

struct FusedTreeProvider<'a> {
    client: &'a Arc<RegistryClient>,
    route_table: &'a RouteTable,
    shared_cache: &'a SharedCache,
    shared_fact_cache: Option<&'a SharedCache>,
    policy: &'a ResolverPolicy,
    extension_overlay: &'a crate::package_extensions::ExtendedManifestOverlay,
    metadata_sem: &'a Arc<tokio::sync::Semaphore>,
    policy_sem: &'a Arc<tokio::sync::Semaphore>,
    spec_tx: Option<&'a tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    dispatcher_rpc_count: AtomicU64,
    tarball_dispatched_count: AtomicU64,
    worker_batch_disabled: &'a AtomicBool,
    release_age_package_names: &'a [String],
    release_age_all_packages: bool,
    trace_metadata_fetches: bool,
}

type MetadataTimeline = std::sync::Mutex<AHashMap<MetadataFetchKey, tracing::Span>>;
const MAX_METADATA_TIMELINE_REQUESTS: usize = 1024;

struct MetadataFetchDispatch<'a> {
    timeline: Option<&'a MetadataTimeline>,
    telemetry: &'a Arc<MetadataFetchTelemetry>,
    client: &'a Arc<RegistryClient>,
    route_table: &'a RouteTable,
    policy: &'a ResolverPolicy,
    trace_metadata_fetches: bool,
    /// Requests that failed in an earlier pass of this resolution, answered
    /// with the same failure instead of asked again.
    replayed_failures: &'a AHashMap<MetadataFetchKey, ResolveError>,
}

#[derive(Default)]
struct MetadataFetchTelemetry {
    active: AtomicU64,
    active_high_water: AtomicU64,
    semaphore_wait_count: AtomicU64,
    semaphore_wait_ns: AtomicU64,
}

impl MetadataFetchTelemetry {
    fn enter(self: &Arc<Self>) -> ActiveMetadataFetch {
        let active = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        self.active_high_water.fetch_max(active, Ordering::Relaxed);
        ActiveMetadataFetch {
            telemetry: Arc::clone(self),
        }
    }

    fn record_wait_duration(&self, elapsed: std::time::Duration) {
        let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let _ =
            self.semaphore_wait_ns
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    Some(current.saturating_add(elapsed_ns))
                });
    }
}

struct ActiveMetadataFetch {
    telemetry: Arc<MetadataFetchTelemetry>,
}

impl Drop for ActiveMetadataFetch {
    fn drop(&mut self) {
        self.telemetry.active.fetch_sub(1, Ordering::Relaxed);
    }
}

fn record_pending_high_water(high_water: &mut u64, pending: usize) {
    *high_water = (*high_water).max(u64::try_from(pending).unwrap_or(u64::MAX));
}

fn duration_ns(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

async fn record_manifest_wait<F, T>(enabled: bool, total_ns: &mut u64, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let started = enabled.then(Instant::now);
    let output = future.await;
    if let Some(started) = started {
        *total_ns = total_ns.saturating_add(duration_ns(started.elapsed()));
    }
    output
}

struct OrderedMetadataFetches {
    timeline: Option<Arc<MetadataTimeline>>,
    inflight: AHashSet<CanonicalKey>,
    committed: AHashSet<CanonicalKey>,
    sequences: AHashMap<MetadataFetchKey, u64>,
    inflight_requests: AHashMap<CanonicalKey, BTreeSet<Option<String>>>,
    ready: BTreeMap<u64, (MetadataFetchKey, FetchResult, MetadataCompletionSource)>,
    next_dispatch_sequence: u64,
    next_commit_sequence: u64,
    /// Commit each answer as it arrives instead of in request order; see
    /// [`commit_in_arrival_order`].
    arrival: bool,
}

/// Whether resolution commits metadata as it arrives rather than in the order
/// it asked for it. The version an edge selects depends on its range, its
/// manifest and the root edges alone (transitive edges wait for the root
/// edges of their package), so arrival order builds the same graph and a slow
/// answer holds back only its own subtree. The tree policy, which judges a
/// root edge's whole subtree when the release age covers every package or a
/// trust-history policy applies, reads whatever is cached at that moment, so
/// it keeps request order. `LPM_RESOLVER_COMMIT_ORDER=request` keeps request
/// order everywhere.
fn commit_in_arrival_order(policy: &ResolverPolicy) -> bool {
    commit_in_arrival_order_with(
        policy,
        std::env::var("LPM_RESOLVER_COMMIT_ORDER").ok().as_deref(),
    )
}

pub(super) fn commit_in_arrival_order_with(policy: &ResolverPolicy, setting: Option<&str>) -> bool {
    !setting.is_some_and(|setting| setting.trim().eq_ignore_ascii_case("request"))
        && !policy.release_age_checks_all_packages()
        && !policy.requires_trust_history()
}

/// What the passes of one resolution share, so a request-order rerun works
/// from the arrival-order pass's answers instead of asking again.
#[derive(Default)]
pub(crate) struct PassMemory {
    pub(super) refreshes: super::manifest::MissingRangeRefreshes,
    failed_fetches: AHashMap<MetadataFetchKey, ResolveError>,
    exhausted_hydrations: AHashSet<MetadataFetchKey>,
    /// Fetch failures the current pass met that no earlier pass had.
    new_failures: usize,
    /// The pass failed once the graph was complete (the peer drain, or a
    /// dependency deferred through an optional parent), where the failure
    /// no longer depends on the order answers arrived in.
    failed_at_fixed_point: bool,
}

impl PassMemory {
    fn record_failure(&mut self, request: &MetadataFetchKey, error: &ResolveError) {
        if !self.failed_fetches.contains_key(request) {
            self.new_failures += 1;
            self.failed_fetches.insert(request.clone(), error.clone());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetadataCompletionSource {
    Cached,
    Fetched,
}

impl OrderedMetadataFetches {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            timeline: None,
            inflight: AHashSet::with_capacity(capacity),
            committed: AHashSet::with_capacity(capacity),
            sequences: AHashMap::with_capacity(capacity),
            inflight_requests: AHashMap::with_capacity(capacity),
            ready: BTreeMap::new(),
            next_dispatch_sequence: 0,
            next_commit_sequence: 0,
            arrival: false,
        }
    }

    fn start(&mut self, canonical: &CanonicalKey) -> Result<bool, ResolveError> {
        self.start_request(&MetadataFetchKey::packument(canonical.clone()))
    }

    fn coalesce_request(&self, mut request: MetadataFetchKey) -> MetadataFetchKey {
        if let Some(requests) = self.inflight_requests.get(&request.canonical)
            && let Some(first) = requests.first()
            && (request.exact_version.is_none() || first.is_none())
        {
            request.exact_version = first.clone();
        }
        request
    }

    fn start_request(&mut self, request: &MetadataFetchKey) -> Result<bool, ResolveError> {
        if self.sequences.contains_key(request) {
            return Ok(false);
        }
        let sequence = self.next_dispatch_sequence;
        self.next_dispatch_sequence = self
            .next_dispatch_sequence
            .checked_add(1)
            .ok_or_else(|| ResolveError::Internal("metadata dispatch sequence overflow".into()))?;
        if let Some(timeline) = &self.timeline {
            let mut timeline = timeline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if timeline.len() < MAX_METADATA_TIMELINE_REQUESTS {
                let span = tracing::debug_span!(target: "lpm_install_timeline", "resolver_metadata", sequence);
                timeline.insert(request.clone(), span);
            } else {
                tracing::event!(name: "metadata_correlation_dropped", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            }
        }
        self.sequences.insert(request.clone(), sequence);
        self.inflight.insert(request.canonical.clone());
        self.inflight_requests
            .entry(request.canonical.clone())
            .or_default()
            .insert(request.exact_version.clone());
        Ok(true)
    }

    fn queue_if_tracked(
        &mut self,
        canonical: CanonicalKey,
        result: FetchResult,
    ) -> Result<Option<FetchResult>, ResolveError> {
        self.queue_if_tracked_from(
            MetadataFetchKey::packument(canonical),
            result,
            MetadataCompletionSource::Fetched,
        )
    }

    fn queue_if_tracked_from(
        &mut self,
        request: MetadataFetchKey,
        result: FetchResult,
        source: MetadataCompletionSource,
    ) -> Result<Option<FetchResult>, ResolveError> {
        let Some(sequence) = self.sequences.get(&request).copied() else {
            return Ok(Some(result));
        };
        if let Some(timeline) = &self.timeline {
            let guard = timeline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(span) = guard.get(&request) {
                tracing::event!(name: "resolver_observed", target: "lpm_install_timeline", parent: span, tracing::Level::DEBUG, cached = source == MetadataCompletionSource::Cached);
            }
        }
        if let Some((_, _, existing_source)) = self.ready.get(&sequence) {
            if *existing_source == MetadataCompletionSource::Cached {
                return Ok(None);
            }
            if source == MetadataCompletionSource::Cached {
                self.ready.insert(sequence, (request, result, source));
                return Ok(None);
            }
            return Err(ResolveError::Internal(format!(
                "duplicate metadata completion for {request:?}"
            )));
        }
        self.ready.insert(sequence, (request, result, source));
        Ok(None)
    }

    fn queue_tracked(
        &mut self,
        request: MetadataFetchKey,
        result: FetchResult,
    ) -> Result<(), ResolveError> {
        match self.queue_if_tracked_from(
            request.clone(),
            result,
            MetadataCompletionSource::Fetched,
        )? {
            None => Ok(()),
            Some(_) => Err(ResolveError::Internal(format!(
                "metadata completion without a dispatch sequence for {request:?}"
            ))),
        }
    }

    fn queue_cached_tracked(
        &mut self,
        canonical: CanonicalKey,
        result: FetchResult,
    ) -> Result<(), ResolveError> {
        match self.queue_if_tracked_from(
            MetadataFetchKey::packument(canonical.clone()),
            result,
            MetadataCompletionSource::Cached,
        )? {
            None => Ok(()),
            Some(_) => Err(ResolveError::Internal(format!(
                "cached metadata completion without a dispatch sequence for {canonical}"
            ))),
        }
    }

    fn commit_ready(
        &mut self,
        completion: &mut MetadataFetchCompletion<'_>,
    ) -> Result<(), ResolveError> {
        loop {
            let next = if self.arrival {
                self.ready.pop_first()
            } else {
                self.ready
                    .remove(&self.next_commit_sequence)
                    .map(|entry| (self.next_commit_sequence, entry))
            };
            let Some((committed_sequence, (request, result, _))) = next else {
                break;
            };
            let canonical = request.canonical.clone();
            let sequence = self.sequences.remove(&request);
            debug_assert_eq!(sequence, Some(committed_sequence));
            if let Some(requests) = self.inflight_requests.get_mut(&canonical) {
                requests.remove(&request.exact_version);
                if requests.is_empty() {
                    self.inflight_requests.remove(&canonical);
                    self.inflight.remove(&canonical);
                }
            }
            if !self.arrival {
                self.next_commit_sequence =
                    self.next_commit_sequence.checked_add(1).ok_or_else(|| {
                        ResolveError::Internal("metadata commit sequence overflow".into())
                    })?;
            }
            let span = self
                .timeline
                .as_ref()
                .and_then(|timeline| {
                    timeline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&request)
                })
                .unwrap_or_else(tracing::Span::none);
            tracing::event!(name: "graph_commit_start", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
            let completed = complete_metadata_fetch(request, result, completion);
            tracing::event!(name: "graph_commit_end", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = completed.is_ok());
            if completed? {
                self.committed.insert(canonical);
            }
        }
        Ok(())
    }

    fn has_committed(&self, canonical: &CanonicalKey) -> bool {
        self.committed.contains(canonical)
    }

    fn is_blocked_behind_earlier(&self, request: &MetadataFetchKey) -> bool {
        !self.arrival
            && self
                .sequences
                .get(request)
                .is_some_and(|&sequence| sequence > self.next_commit_sequence)
    }

    fn inflight(&self) -> &AHashSet<CanonicalKey> {
        &self.inflight
    }

    fn len(&self) -> usize {
        self.sequences.len()
    }

    fn is_empty(&self) -> bool {
        self.inflight.is_empty() && self.sequences.is_empty() && self.ready.is_empty()
    }
}

impl TreeManifestProvider for FusedTreeProvider<'_> {
    fn cached_manifest(&self, canonical: &CanonicalKey) -> Option<Arc<CachedPackageInfo>> {
        self.shared_cache
            .get(canonical)
            .filter(|entry| {
                let info = entry.value();
                info.versions_complete || !info.versions.is_empty()
            })
            .map(|entry| {
                self.extension_overlay
                    .apply(canonical, entry.value().clone())
            })
    }

    fn ensure_manifest<'a>(
        &'a self,
        canonical: &'a CanonicalKey,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if let Some(info_arc) = cached_manifest_from_importer_or_facts(
                self.shared_cache,
                self.shared_fact_cache,
                canonical,
            ) && (info_arc.versions_complete || !info_arc.versions.is_empty())
            {
                let info = ensure_policy_metadata_for_cached_manifest(
                    canonical,
                    info_arc,
                    self.client,
                    self.route_table,
                    self.shared_cache,
                    self.policy,
                    self.trace_metadata_fetches,
                )
                .await?;
                return Ok(self.extension_overlay.apply(canonical, info));
            }

            let permit = Arc::clone(self.metadata_sem)
                .acquire_owned()
                .await
                .map_err(|_| ResolveError::Cancelled("metadata semaphore closed".to_string()))?;
            let fetched = fetch_metadata_for_resolver_with_permit(
                self.client,
                self.route_table,
                canonical,
                self.policy,
                self.spec_tx.is_some(),
                self.trace_metadata_fetches,
                permit,
                self.policy_sem,
            )
            .await?;
            let FetchedMetadata {
                speculation,
                info: info_arc,
                shared_fact,
                ..
            } = fetched;
            publish_direct_base_fact(
                self.shared_fact_cache,
                self.route_table,
                canonical,
                shared_fact,
            );
            insert_or_merge_cached_package_info(
                self.shared_cache,
                canonical.clone(),
                info_arc.clone(),
            );
            self.dispatcher_rpc_count.fetch_add(1, Ordering::Relaxed);
            if let (Some(tx), Some(speculation)) = (self.spec_tx, speculation)
                && tx.try_send((canonical.to_string(), speculation)).is_ok()
            {
                self.tarball_dispatched_count
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(self.extension_overlay.apply(canonical, info_arc))
        })
    }

    fn prefetch_manifests<'a>(
        &'a self,
        canonicals: &'a [CanonicalKey],
        direct_limit: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = usize> + Send + 'a>> {
        Box::pin(async move {
            if canonicals.is_empty() {
                return 0;
            }

            let worker_enabled = !self.worker_batch_disabled.load(Ordering::Relaxed);
            let mut seen = AHashSet::with_capacity(canonicals.len());
            let mut worker_names = Vec::new();
            let mut direct_canonicals = Vec::new();
            for canonical in canonicals {
                if self.shared_cache.contains_key(canonical)
                    || self
                        .shared_fact_cache
                        .is_some_and(|facts| facts.contains_key(canonical))
                {
                    continue;
                }
                if !seen.insert(canonical.clone()) {
                    continue;
                }
                match canonical {
                    CanonicalKey::Npm { name }
                        if worker_enabled
                            && matches!(
                                self.route_table.route_for_package(name),
                                UpstreamRoute::LpmWorker
                            ) =>
                    {
                        worker_names.push(name.clone());
                    }
                    CanonicalKey::Npm { .. } | CanonicalKey::Lpm { .. }
                        if direct_canonicals.len() < direct_limit =>
                    {
                        direct_canonicals.push(canonical.clone());
                    }
                    _ => {}
                }
            }

            let worker_names = if !worker_names.is_empty() && self.client.prefer_offline() {
                self.client.filter_uncached_worker_names(worker_names).await
            } else {
                worker_names
            };
            if !worker_names.is_empty() {
                match self
                    .client
                    .batch_metadata_deep_with_release_age_packages(
                        &worker_names,
                        self.release_age_package_names,
                        self.release_age_all_packages,
                    )
                    .await
                {
                    Ok(batch) => {
                        self.dispatcher_rpc_count.fetch_add(1, Ordering::Relaxed);
                        for (name, meta) in batch {
                            let canonical = crate::package::CanonicalKey::from_dep_name(&name);
                            if matches!(canonical, crate::package::CanonicalKey::Root) {
                                continue;
                            }
                            if !matches!(
                                self.route_table.route_for_package(&name),
                                UpstreamRoute::LpmWorker
                            ) {
                                continue;
                            }
                            let fetched = parse_fetched_metadata(
                                meta,
                                self.spec_tx.is_some(),
                                self.trace_metadata_fetches,
                            );
                            let FetchedMetadata {
                                speculation, info, ..
                            } = fetched;
                            insert_or_merge_cached_package_info(
                                self.shared_cache,
                                canonical.clone(),
                                info,
                            );
                            if let (Some(tx), Some(speculation)) = (self.spec_tx, speculation)
                                && tx.try_send((canonical.to_string(), speculation)).is_ok()
                            {
                                self.tarball_dispatched_count
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(e) => {
                        self.worker_batch_disabled.store(true, Ordering::Relaxed);
                        tracing::debug!(
                            "greedy-fusion: Worker tree prefetch batch failed ({} names): {e} \
                             — falling back to per-package dispatch",
                            worker_names.len()
                        );
                    }
                }
            }

            if direct_canonicals.is_empty() {
                return 0;
            }

            let direct_count = direct_canonicals.len();
            let concurrency = direct_count.clamp(1, 8);
            futures::stream::iter(direct_canonicals)
                .map(|canonical| async move { self.ensure_manifest(&canonical).await.is_ok() })
                .buffer_unordered(concurrency)
                .collect::<Vec<bool>>()
                .await
                .into_iter()
                .filter(|ok| *ok)
                .count()
        })
    }
}

struct PendingMetadataFetch {
    timeline: tracing::Span,
    canonical: CanonicalKey,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    policy: ResolverPolicy,
    exact_version: Option<String>,
    exact_is_preferred_only: bool,
    preferred_range: Option<NpmRange>,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    telemetry: Arc<MetadataFetchTelemetry>,
    queued_at: Instant,
    defer_to_background: bool,
}

#[derive(Default)]
struct PendingDemandQueue {
    priority: VecDeque<PendingMetadataFetch>,
    deferred: VecDeque<PendingMetadataFetch>,
}

impl PendingDemandQueue {
    #[inline]
    fn push(&mut self, item: PendingMetadataFetch, defer: bool) {
        if defer {
            self.deferred.push_back(item);
        } else {
            self.priority.push_back(item);
        }
    }

    #[inline]
    fn pop_next(&mut self) -> Option<PendingMetadataFetch> {
        self.priority
            .pop_front()
            .or_else(|| self.deferred.pop_front())
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.priority.is_empty() && self.deferred.is_empty()
    }

    #[cfg(test)]
    #[inline]
    fn len(&self) -> usize {
        self.priority.len() + self.deferred.len()
    }
}

fn is_likely_foreign_platform_package_for_host(
    name: &str,
    host_os: Option<&str>,
    host_cpu: Option<&str>,
) -> bool {
    const KNOWN_OS: &[&str] = &[
        "darwin",
        "linux",
        "win32",
        "freebsd",
        "openbsd",
        "netbsd",
        "android",
        "sunos",
        "aix",
        "openharmony",
    ];
    const KNOWN_CPU: &[&str] = &[
        "arm64", "x64", "ia32", "arm", "ppc64", "s390x", "riscv64", "loong64", "mips64el",
    ];

    let unscoped = name.rsplit_once('/').map_or(name, |(_, rest)| rest);
    let mut saw_os = false;
    let mut matched_os = false;
    let mut saw_cpu = false;
    let mut matched_cpu = false;

    for token in unscoped.split('-') {
        if KNOWN_OS
            .iter()
            .any(|known| token.eq_ignore_ascii_case(known))
        {
            saw_os = true;
            if host_os.is_some_and(|os| token.eq_ignore_ascii_case(os)) {
                matched_os = true;
            }
        }
        if KNOWN_CPU
            .iter()
            .any(|known| token.eq_ignore_ascii_case(known))
        {
            saw_cpu = true;
            if host_cpu.is_some_and(|cpu| token.eq_ignore_ascii_case(cpu)) {
                matched_cpu = true;
            }
        }
    }

    (saw_os && !matched_os) || (saw_cpu && !matched_cpu)
}

#[inline]
fn is_likely_foreign_platform_package(name: &str) -> bool {
    let target = lpm_common::platform::TargetPlatform::effective();
    is_likely_foreign_platform_package_for_host(name, Some(target.os), Some(target.cpu))
}

const MAX_PREFETCHED_READY_CACHE: usize = 256;
const MAX_PREFETCH_PENDING: usize = 64;
const MAX_PREFETCH_DEPTH: u8 = 3;
const MAX_PREFETCH_PER_BLOCKED_CALL: usize = 64;
/// Bound on stale-cache seeds in one resolution, far above any real closure.
const MAX_STALE_SEEDS: usize = 16_384;
/// Revalidated answers held for demand that hasn't asked yet. Past this the
/// wave pauses; an answer it drops still refreshed the cache.
const MAX_STALE_PREFETCHED_READY: usize = 512;
const MAX_HYDRATION_ATTEMPTS: u8 = 2;

fn prefetched_result_usable(
    result: &FetchResult,
    exact_version: Option<&str>,
    preferred_range: Option<&NpmRange>,
) -> bool {
    match result {
        Ok(fetched) => {
            let covers_requested = if fetched.info.versions_complete {
                true
            } else if let Some(version) = exact_version {
                fetched.info.version_view(version).is_some()
            } else if let Some(range) = preferred_range {
                !fetched.info.needs_metadata_for_range(range)
                    || fetched.info.preferred_latest_satisfies(range)
            } else {
                false
            };
            let platform_ok = match exact_version {
                Some(version) => !fetched.info.needs_platform_metadata_for_version(version),
                None => !fetched.info.needs_platform_metadata(),
            };
            covers_requested && platform_ok
        }
        Err(_) => false,
    }
}

struct PendingPrefetch {
    canonical: CanonicalKey,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    policy: ResolverPolicy,
    exact_version: Option<String>,
    preferred_range: Option<NpmRange>,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    telemetry: Arc<MetadataFetchTelemetry>,
    /// Revalidates an expired entry through the same request demand would
    /// make, so the entry's validator applies, rather than the cheaper
    /// speculative path, which sends a complete-history request without one.
    revalidates_stale_entry: bool,
}

struct PromotedPrefetch {
    request_key: MetadataFetchKey,
    pending: PendingMetadataFetch,
}

struct MetadataFetchScheduler {
    semaphore: Arc<tokio::sync::Semaphore>,
    exact_document_semaphore: Arc<tokio::sync::Semaphore>,
    policy_semaphore: Arc<tokio::sync::Semaphore>,
    /// Bounds the stale-cache wave instead of the packument permits demand
    /// needs.
    revalidation_semaphore: Arc<tokio::sync::Semaphore>,
    jobs: tokio::task::JoinSet<(MetadataFetchKey, FetchResult)>,
    prefetch_jobs: tokio::task::JoinSet<(CanonicalKey, FetchResult, bool)>,
    prefetch_inflight: AHashSet<CanonicalKey>,
    prefetch_pending: VecDeque<PendingPrefetch>,
    prefetch_queued: AHashSet<CanonicalKey>,
    prefetched_ready: AHashMap<CanonicalKey, FetchResult>,
    promoted_prefetches: AHashMap<CanonicalKey, Vec<PromotedPrefetch>>,
    prefetch_cap: usize,
    pending: PendingDemandQueue,
    pending_exact_documents: PendingDemandQueue,
    ready: VecDeque<(MetadataFetchKey, FetchResult)>,
    fallback_metadata: Arc<FallbackMetadata>,
    /// Packages the resolver has asked for, which a speculative prefetch
    /// would only duplicate.
    demanded: AHashSet<CanonicalKey>,
    /// Seeds of the stale-cache wave: each reads one package's expired cache
    /// entry and names the dependencies its resolution would ask for next.
    stale_seed_jobs: tokio::task::JoinSet<StaleSeed>,
    stale_seeded: AHashSet<(CanonicalKey, String)>,
    stale_seed_context: Option<Arc<StaleSeedContext>>,
    /// Until a direct-dependency probe actually finds an expired cache entry,
    /// bound probes to a small canary budget so fresh-cache runs don't spawn
    /// hundreds of doomed blocking reads. Deferred direct seeds drain as soon
    /// as any canary confirms a stale cache.
    stale_seed_confirmed: bool,
    stale_seed_probes_used: usize,
    stale_seed_deferred: Vec<(CanonicalKey, NpmRange, bool)>,
    stale_prefetch_pending: VecDeque<(CanonicalKey, NpmRange)>,
    stale_prefetch_queued: AHashSet<CanonicalKey>,
    stale_prefetch_inflight: AHashSet<CanonicalKey>,
    stale_prefetched_ready: AHashMap<CanonicalKey, FetchResult>,
    /// Packages the wave has revalidated or tried to, so a failed attempt
    /// isn't repeated for every seed that names the package again.
    stale_revalidation_attempted: AHashSet<CanonicalKey>,
}

/// What every stale-cache seed and the revalidations it starts share.
struct StaleSeedContext {
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    policy: ResolverPolicy,
    telemetry: Arc<MetadataFetchTelemetry>,
    trace_metadata_fetches: bool,
    include_speculation: bool,
    /// Packages an override may redirect, whose expired view can't say
    /// what demand will ask for.
    override_targets: Arc<std::collections::HashSet<String>>,
    /// False when the metadata cache holds nothing: no seed could find an
    /// expired entry, so none is started.
    cache_has_entries: bool,
    /// Each package's expired view, read once and asked again for every
    /// range the package appears with; None when it has no expired entry.
    views: std::sync::Mutex<AHashMap<CanonicalKey, Option<Arc<StaleSeedView>>>>,
}

/// What one stale-cache seed found for a package and range.
struct StaleSeed {
    canonical: CanonicalKey,
    range: NpmRange,
    /// The dependencies its expired entry names, or None when it has no
    /// expired entry.
    dependencies: Option<Vec<(CanonicalKey, NpmRange)>>,
}

#[derive(Default)]
struct FallbackMetadata {
    packages: std::sync::Mutex<AHashMap<CanonicalKey, Arc<tokio::sync::OnceCell<FetchedMetadata>>>>,
}

impl FallbackMetadata {
    fn package(&self, canonical: &CanonicalKey) -> Arc<tokio::sync::OnceCell<FetchedMetadata>> {
        Arc::clone(
            self.packages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(canonical.clone())
                .or_default(),
        )
    }
}

impl MetadataFetchScheduler {
    #[cfg(test)]
    fn new(
        semaphore: Arc<tokio::sync::Semaphore>,
        exact_document_semaphore: Arc<tokio::sync::Semaphore>,
    ) -> Self {
        let revalidation_semaphore = Arc::new(tokio::sync::Semaphore::new(revalidation_limit(
            semaphore.available_permits(),
        )));
        Self::with_policy_semaphore(
            semaphore,
            exact_document_semaphore,
            Arc::new(tokio::sync::Semaphore::new(24)),
            revalidation_semaphore,
        )
    }

    fn with_policy_semaphore(
        semaphore: Arc<tokio::sync::Semaphore>,
        exact_document_semaphore: Arc<tokio::sync::Semaphore>,
        policy_semaphore: Arc<tokio::sync::Semaphore>,
        revalidation_semaphore: Arc<tokio::sync::Semaphore>,
    ) -> Self {
        let prefetch_cap = (semaphore.available_permits() / 2).clamp(1, 12);
        Self {
            semaphore,
            exact_document_semaphore,
            policy_semaphore,
            revalidation_semaphore,
            jobs: tokio::task::JoinSet::new(),
            prefetch_jobs: tokio::task::JoinSet::new(),
            prefetch_inflight: AHashSet::with_capacity(prefetch_cap),
            prefetch_pending: VecDeque::new(),
            prefetch_queued: AHashSet::new(),
            prefetched_ready: AHashMap::new(),
            promoted_prefetches: AHashMap::new(),
            prefetch_cap,
            pending: PendingDemandQueue::default(),
            pending_exact_documents: PendingDemandQueue::default(),
            ready: VecDeque::new(),
            fallback_metadata: Arc::default(),
            demanded: AHashSet::new(),
            stale_seed_jobs: tokio::task::JoinSet::new(),
            stale_seeded: AHashSet::new(),
            stale_seed_context: None,
            stale_seed_confirmed: false,
            stale_seed_probes_used: 0,
            stale_seed_deferred: Vec::new(),
            stale_prefetch_pending: VecDeque::new(),
            stale_prefetch_queued: AHashSet::new(),
            stale_prefetch_inflight: AHashSet::new(),
            stale_prefetched_ready: AHashMap::new(),
            stale_revalidation_attempted: AHashSet::new(),
        }
    }

    fn spawn_prefetch(
        &mut self,
        pending: PendingPrefetch,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.prefetch_inflight.insert(pending.canonical.clone());
        let policy_semaphore = Arc::clone(&self.policy_semaphore);
        let exact_document_lane = pending.exact_version.is_some()
            && exact_document_lane_eligible(
                &pending.client,
                &pending.route_table,
                &pending.canonical,
                &pending.policy,
            );
        // A failed stale-cache revalidation is a guess gone wrong; demand
        // retries on its own rather than inheriting the error.
        let is_plain_packument_prefetch = pending.exact_version.is_none()
            && pending.preferred_range.is_none()
            && !pending.revalidates_stale_entry;
        self.prefetch_jobs.spawn(async move {
            let _active_fetch = pending.telemetry.enter();
            let result = if exact_document_lane {
                let version = pending
                    .exact_version
                    .as_deref()
                    .expect("exact-document prefetch requires an exact version");
                match try_fetch_exact_metadata_for_resolver(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    version,
                    &pending.policy,
                    ExactLaneOptions {
                        include_speculation: pending.include_speculation,
                        trace_metadata_fetches: pending.trace_metadata_fetches,
                        policy_semaphore: Some(&policy_semaphore),
                    },
                )
                .await
                {
                    ExactMetadataFetchOutcome::Hit(fetched) => {
                        drop(permit);
                        Ok(fetched)
                    }
                    ExactMetadataFetchOutcome::Refused(error) => {
                        drop(permit);
                        Err(error)
                    }
                    outcome @ (ExactMetadataFetchOutcome::Fallback
                    | ExactMetadataFetchOutcome::ReleaseAgeUnproven) => {
                        if matches!(outcome, ExactMetadataFetchOutcome::ReleaseAgeUnproven) {
                            lpm_registry::timing::record_exact_document_policy_bypass();
                        }
                        fetch_metadata_for_resolver_with_permit_and_exact(
                            &pending.client,
                            &pending.route_table,
                            &pending.canonical,
                            &pending.policy,
                            pending.include_speculation,
                            pending.trace_metadata_fetches,
                            permit,
                            &policy_semaphore,
                            pending.exact_version.as_deref(),
                        )
                        .await
                    }
                }
            } else if pending.exact_version.is_none()
                && pending.revalidates_stale_entry
                && let Some(range) = pending.preferred_range
            {
                let _permit = permit;
                fetch_preferred_metadata_for_resolver(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    &pending.policy,
                    pending.include_speculation,
                    pending.trace_metadata_fetches,
                    range,
                )
                .await
            } else if pending.exact_version.is_none()
                && let Some(range) = pending.preferred_range
            {
                fetch_preferred_prefetch_metadata_for_resolver(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    &pending.policy,
                    pending.include_speculation,
                    pending.trace_metadata_fetches,
                    permit,
                    &policy_semaphore,
                    range,
                )
                .await
            } else {
                fetch_metadata_for_resolver_with_permit_and_exact(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    &pending.policy,
                    pending.include_speculation,
                    pending.trace_metadata_fetches,
                    permit,
                    &policy_semaphore,
                    pending.exact_version.as_deref(),
                )
                .await
            };
            (pending.canonical, result, is_plain_packument_prefetch)
        });
    }

    /// Start the stale-cache wave from a package demand just asked for: read
    /// its expired cache entry, if any, in the background, and seed each
    /// dependency it names in turn. A dependency whose own expired entry is
    /// found is revalidated ahead of demand, so a stale cache revalidates in
    /// one wave rather than one dependency level at a time. Answers still
    /// commit only after they arrive.
    fn seed_stale_closure(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: &CanonicalKey,
        range: &NpmRange,
        is_direct: bool,
        include_speculation: bool,
        overrides: &OverrideSet,
    ) {
        if self.stale_seed_context.is_none() {
            self.stale_seed_context = Some(Arc::new(StaleSeedContext {
                client: dispatch.client.clone(),
                route_table: dispatch.route_table.clone(),
                policy: dispatch.policy.clone(),
                telemetry: Arc::clone(dispatch.telemetry),
                trace_metadata_fetches: dispatch.trace_metadata_fetches,
                include_speculation,
                override_targets: Arc::new(overrides.target_names().clone()),
                cache_has_entries: dispatch.client.has_metadata_cache_entries(),
                views: std::sync::Mutex::default(),
            }));
        }
        // Check eligibility before consuming the canary probe budget so
        // non-NpmDirect, overridden, or duplicate packages cannot exhaust
        // the canary probes and disable stale-cache revalidation.
        let Some(context) = self.stale_seed_context.as_ref() else {
            return;
        };
        let CanonicalKey::Npm { name } = canonical else {
            return;
        };
        let seed_key = (canonical.clone(), range.to_string());
        if !context.cache_has_entries
            || context.override_targets.contains(name)
            || !matches!(
                context.route_table.route_for_package(name),
                UpstreamRoute::NpmDirect
            )
            || self.stale_seeded.len() >= MAX_STALE_SEEDS
            || self.stale_seeded.contains(&seed_key)
        {
            return;
        }
        const STALE_SEED_CANARY_PROBES: usize = 4;
        if !self.stale_seed_confirmed {
            if self.stale_seed_probes_used >= STALE_SEED_CANARY_PROBES {
                if self.stale_seed_deferred.len() < MAX_STALE_SEEDS {
                    self.stale_seed_deferred
                        .push((canonical.clone(), range.clone(), is_direct));
                }
                return;
            }
            self.stale_seed_probes_used += 1;
        }
        self.spawn_stale_seed(canonical.clone(), range.clone(), is_direct);
    }

    fn spawn_stale_seed(&mut self, canonical: CanonicalKey, range: NpmRange, is_direct: bool) {
        let Some(context) = self.stale_seed_context.as_ref().map(Arc::clone) else {
            return;
        };
        let CanonicalKey::Npm { name } = &canonical else {
            return;
        };
        if !context.cache_has_entries
            || context.override_targets.contains(name)
            || !matches!(
                context.route_table.route_for_package(name),
                UpstreamRoute::NpmDirect
            )
            || self.stale_seeded.len() >= MAX_STALE_SEEDS
            || !self
                .stale_seeded
                .insert((canonical.clone(), range.to_string()))
        {
            return;
        }
        self.stale_seed_jobs.spawn(async move {
            let remembered = context
                .views
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&canonical)
                .cloned();
            let view = match remembered {
                Some(view) => view,
                None => {
                    let view = read_stale_seed_view(&context.client, &canonical)
                        .await
                        .map(Arc::new);
                    context
                        .views
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(canonical.clone(), view.clone());
                    view
                }
            };
            let dependencies = view.map(|view| {
                stale_seed_dependencies(&view, &canonical, &range, &context.policy, is_direct)
            });
            StaleSeed {
                canonical,
                range,
                dependencies,
            }
        });
    }

    /// Revalidate the seeded package ahead of demand when its expired entry
    /// was found and demand would take the same request, then seed each
    /// dependency the entry names. Exact pins are never revalidated: their
    /// version documents don't expire.
    fn take_stale_seed(&mut self, seed: StaleSeed) {
        let Some(context) = self.stale_seed_context.as_ref().map(Arc::clone) else {
            return;
        };
        let StaleSeed {
            canonical,
            range,
            dependencies,
        } = seed;
        let Some(dependencies) = dependencies else {
            return;
        };
        if !self.stale_seed_confirmed {
            self.stale_seed_confirmed = true;
            let deferred = std::mem::take(&mut self.stale_seed_deferred);
            for (dep_canonical, dep_range, dep_is_direct) in deferred {
                self.spawn_stale_seed(dep_canonical, dep_range, dep_is_direct);
            }
        }
        if range.exact_version_ref().is_none()
            && range.dist_tag().is_none_or(|tag| tag == "latest")
            && exact_metadata_fast_path_eligible(
                &context.client,
                &context.route_table,
                &canonical,
                &context.policy,
            )
            && !self.demanded.contains(&canonical)
            && !self.prefetch_inflight.contains(&canonical)
            && !self.prefetched_ready.contains_key(&canonical)
            && !self.stale_prefetched_ready.contains_key(&canonical)
            && !self.prefetch_queued.contains(&canonical)
            && self.stale_revalidation_attempted.insert(canonical.clone())
        {
            self.stale_prefetch_queued.insert(canonical.clone());
            self.stale_prefetch_pending.push_back((canonical, range));
        }
        for (dependency, dependency_range) in dependencies {
            self.spawn_stale_seed(dependency, dependency_range, false);
        }
    }

    fn drain_stale_prefetch_pending(&mut self) {
        let Some(context) = self.stale_seed_context.as_ref().map(Arc::clone) else {
            return;
        };
        while self.stale_prefetched_ready.len() < MAX_STALE_PREFETCHED_READY {
            let Some((canonical, range)) = self.stale_prefetch_pending.pop_front() else {
                break;
            };
            if !self.stale_prefetch_queued.remove(&canonical)
                || self.demanded.contains(&canonical)
                || self.prefetch_inflight.contains(&canonical)
                || self.prefetched_ready.contains_key(&canonical)
                || self.stale_prefetched_ready.contains_key(&canonical)
            {
                continue;
            }
            let Ok(permit) = Arc::clone(&self.revalidation_semaphore).try_acquire_owned() else {
                self.stale_prefetch_queued.insert(canonical.clone());
                self.stale_prefetch_pending.push_front((canonical, range));
                break;
            };
            lpm_registry::timing::record_stale_revalidation_prefetch();
            self.stale_prefetch_inflight.insert(canonical.clone());
            self.spawn_prefetch(
                PendingPrefetch {
                    canonical,
                    client: context.client.clone(),
                    route_table: context.route_table.clone(),
                    policy: context.policy.clone(),
                    exact_version: None,
                    preferred_range: Some(range),
                    include_speculation: context.include_speculation,
                    trace_metadata_fetches: context.trace_metadata_fetches,
                    telemetry: Arc::clone(&context.telemetry),
                    revalidates_stale_entry: true,
                },
                permit,
            );
        }
    }

    fn drain_prefetch_pending(&mut self) {
        while self.pending.is_empty()
            && self.prefetch_inflight.len() < self.prefetch_cap
            && self.prefetched_ready.len() < MAX_PREFETCHED_READY_CACHE
            && self.semaphore.available_permits() > 1
        {
            let Some(pending) = self.prefetch_pending.pop_front() else {
                break;
            };
            if !self.prefetch_queued.remove(&pending.canonical)
                || self.prefetch_inflight.contains(&pending.canonical)
                || self.prefetched_ready.contains_key(&pending.canonical)
            {
                continue;
            }
            match Arc::clone(&self.semaphore).try_acquire_owned() {
                Ok(permit) => self.spawn_prefetch(pending, permit),
                Err(_) => {
                    self.prefetch_queued.insert(pending.canonical.clone());
                    self.prefetch_pending.push_front(pending);
                    break;
                }
            }
        }
    }

    fn enqueue_prefetch(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: CanonicalKey,
        exact_version: Option<String>,
        preferred_range: Option<NpmRange>,
        include_speculation: bool,
    ) -> bool {
        let CanonicalKey::Npm { name } = &canonical else {
            return false;
        };
        if !matches!(
            dispatch.route_table.route_for_package(name),
            UpstreamRoute::NpmDirect
        ) {
            return false;
        }
        if self.prefetched_ready.len() >= MAX_PREFETCHED_READY_CACHE
            || self.prefetch_inflight.contains(&canonical)
            || self.prefetched_ready.contains_key(&canonical)
            || self.prefetch_queued.contains(&canonical)
        {
            return false;
        }
        let can_spawn_now = self.pending.is_empty()
            && self.prefetch_inflight.len() < self.prefetch_cap
            && self.semaphore.available_permits() > 1;
        if !can_spawn_now && self.prefetch_pending.len() >= MAX_PREFETCH_PENDING {
            if self.prefetch_pending.len() > self.prefetch_queued.len() {
                self.prefetch_pending
                    .retain(|entry| self.prefetch_queued.contains(&entry.canonical));
            }
            if self.prefetch_pending.len() >= MAX_PREFETCH_PENDING {
                return false;
            }
        }
        let pending = PendingPrefetch {
            canonical: canonical.clone(),
            client: dispatch.client.clone(),
            route_table: dispatch.route_table.clone(),
            policy: dispatch.policy.clone(),
            exact_version,
            preferred_range,
            include_speculation,
            trace_metadata_fetches: dispatch.trace_metadata_fetches,
            telemetry: Arc::clone(dispatch.telemetry),
            revalidates_stale_entry: false,
        };
        if can_spawn_now && let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
            self.spawn_prefetch(pending, permit);
            return true;
        }
        if self.prefetch_pending.len() >= MAX_PREFETCH_PENDING {
            if self.prefetch_pending.len() > self.prefetch_queued.len() {
                self.prefetch_pending
                    .retain(|entry| self.prefetch_queued.contains(&entry.canonical));
            }
            if self.prefetch_pending.len() >= MAX_PREFETCH_PENDING {
                return false;
            }
        }
        self.prefetch_queued.insert(canonical);
        self.prefetch_pending.push_back(pending);
        true
    }

    fn enqueue_hydration(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        request: MetadataFetchKey,
        info: Arc<CachedPackageInfo>,
        include_speculation: bool,
    ) {
        if let Some(error) = dispatch.replayed_failures.get(&request) {
            self.ready.push_back((request, Err(error.clone())));
            return;
        }
        let client = dispatch.client.clone();
        let route_table = dispatch.route_table.clone();
        let policy = dispatch.policy.clone();
        let policy_semaphore = Arc::clone(&self.policy_semaphore);
        let trace_metadata_fetches = dispatch.trace_metadata_fetches;
        self.jobs.spawn(async move {
            let _policy_permit = policy_semaphore.acquire_owned().await.ok();
            let result = hydrate_cached_manifest_for_edge(
                &request.canonical,
                info,
                &client,
                &route_table,
                &policy,
                trace_metadata_fetches,
                request.exact_version.as_deref(),
                include_speculation,
            )
            .await;
            (request, result)
        });
    }

    fn has_prefetch_for(&self, canonical: &CanonicalKey) -> bool {
        self.prefetched_ready.contains_key(canonical)
            || self.stale_prefetched_ready.contains_key(canonical)
            || self.prefetch_inflight.contains(canonical)
    }

    fn abort_unpromoted_prefetches(&mut self) {
        self.prefetch_pending.clear();
        self.stale_prefetch_pending.clear();
        self.stale_prefetch_queued.clear();
        self.stale_seed_jobs.abort_all();
        self.prefetch_queued.clear();
        if self.promoted_prefetches.is_empty() && !self.prefetch_jobs.is_empty() {
            self.prefetch_jobs.abort_all();
            self.prefetch_inflight.clear();
        }
    }

    fn enqueue(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: CanonicalKey,
        exact_version: Option<String>,
        include_speculation: bool,
    ) {
        self.enqueue_with_options(
            dispatch,
            canonical,
            exact_version,
            false,
            include_speculation,
            None,
            false,
        );
    }

    #[cfg(test)]
    fn enqueue_deferred(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: CanonicalKey,
        exact_version: Option<String>,
        include_speculation: bool,
    ) {
        self.enqueue_with_options(
            dispatch,
            canonical,
            exact_version,
            false,
            include_speculation,
            None,
            true,
        );
    }

    #[cfg(test)]
    fn enqueue_preferred(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: CanonicalKey,
        exact_version: Option<String>,
        include_speculation: bool,
        preferred_range: Option<NpmRange>,
    ) {
        self.enqueue_with_options(
            dispatch,
            canonical,
            exact_version,
            false,
            include_speculation,
            preferred_range,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_with_options(
        &mut self,
        dispatch: &MetadataFetchDispatch<'_>,
        canonical: CanonicalKey,
        exact_version: Option<String>,
        exact_is_preferred_only: bool,
        include_speculation: bool,
        preferred_range: Option<NpmRange>,
        defer_to_background: bool,
    ) {
        let timeline = dispatch
            .timeline
            .and_then(|timeline| {
                let key = MetadataFetchKey::for_request(
                    canonical.clone(),
                    exact_version.clone(),
                    dispatch.client,
                    dispatch.route_table,
                    dispatch.policy,
                );
                timeline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&key)
                    .cloned()
            })
            .unwrap_or_else(tracing::Span::none);
        tracing::event!(name: "metadata_enqueued", target: "lpm_install_timeline", parent: &timeline, tracing::Level::DEBUG, {});
        let client = dispatch.client.clone();
        let route_table = dispatch.route_table.clone();
        let policy = dispatch.policy.clone();
        let request_key = MetadataFetchKey::for_request(
            canonical.clone(),
            exact_version.clone(),
            &client,
            &route_table,
            &policy,
        );
        self.prefetch_queued.remove(&canonical);
        self.stale_prefetch_queued.remove(&canonical);
        self.demanded.insert(canonical.clone());
        if let Some(error) = dispatch.replayed_failures.get(&request_key) {
            self.ready.push_back((request_key, Err(error.clone())));
            return;
        }
        if let Some(prefetched_result) = self
            .prefetched_ready
            .remove(&canonical)
            .or_else(|| self.stale_prefetched_ready.remove(&canonical))
            && prefetched_result_usable(
                &prefetched_result,
                exact_version.as_deref(),
                preferred_range.as_ref(),
            )
        {
            self.ready.push_back((request_key, prefetched_result));
            return;
        }
        // An exact pin's version document never expires, so it needn't wait
        // for a range revalidation the stale-cache wave has in flight.
        if self.prefetch_inflight.contains(&canonical)
            && !(exact_version.is_some() && self.stale_prefetch_inflight.contains(&canonical))
        {
            let pending = PendingMetadataFetch {
                timeline,
                canonical: canonical.clone(),
                client,
                route_table,
                policy,
                exact_version,
                exact_is_preferred_only,
                preferred_range,
                include_speculation,
                trace_metadata_fetches: dispatch.trace_metadata_fetches,
                telemetry: Arc::clone(dispatch.telemetry),
                queued_at: Instant::now(),
                defer_to_background,
            };
            self.promoted_prefetches
                .entry(canonical)
                .or_default()
                .push(PromotedPrefetch {
                    request_key,
                    pending,
                });
            return;
        }
        if !dispatch.trace_metadata_fetches
            && let CanonicalKey::Npm { name } = &canonical
            && let route = route_table.route_for_package(name)
            && let Some(metadata) = client.npm_metadata_memory_cache(name, &route)
            && let Some(fetched) = parse_cached_metadata_for_resolver(
                &metadata,
                &canonical,
                &policy,
                include_speculation,
            )
        {
            tracing::event!(name: "metadata_memory_hit", target: "lpm_install_timeline", parent: &timeline, tracing::Level::DEBUG, {});
            self.ready.push_back((request_key, Ok(fetched)));
            return;
        }

        let pending = PendingMetadataFetch {
            timeline,
            canonical,
            client,
            route_table,
            policy,
            exact_version,
            exact_is_preferred_only,
            preferred_range,
            include_speculation,
            trace_metadata_fetches: dispatch.trace_metadata_fetches,
            telemetry: Arc::clone(dispatch.telemetry),
            queued_at: Instant::now(),
            defer_to_background,
        };
        self.enqueue_pending_demand(pending);
    }

    fn enqueue_pending_demand(&mut self, pending: PendingMetadataFetch) {
        let exact_document_lane = pending.exact_version.is_some()
            && exact_document_lane_eligible(
                &pending.client,
                &pending.route_table,
                &pending.canonical,
                &pending.policy,
            );
        if pending.defer_to_background {
            if exact_document_lane {
                self.pending_exact_documents.push(pending, true);
            } else {
                self.pending.push(pending, true);
            }
            return;
        }
        let semaphore = if exact_document_lane {
            &self.exact_document_semaphore
        } else {
            &self.semaphore
        };
        match Arc::clone(semaphore).try_acquire_owned() {
            Ok(permit) => self.spawn(pending, permit),
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                pending
                    .telemetry
                    .semaphore_wait_count
                    .fetch_add(1, Ordering::Relaxed);
                if exact_document_lane {
                    self.pending_exact_documents.push(pending, false);
                } else {
                    self.pending.push(pending, false);
                }
            }
            Err(tokio::sync::TryAcquireError::Closed) => {
                panic!("metadata semaphore must outlive the resolver")
            }
        }
    }

    fn spawn(&mut self, pending: PendingMetadataFetch, permit: tokio::sync::OwnedSemaphorePermit) {
        if pending.queued_at.elapsed() != Duration::ZERO {
            pending
                .telemetry
                .record_wait_duration(pending.queued_at.elapsed());
        }
        let exact_document_lane = pending.exact_version.is_some()
            && exact_document_lane_eligible(
                &pending.client,
                &pending.route_table,
                &pending.canonical,
                &pending.policy,
            );
        let metadata_semaphore = Arc::clone(&self.semaphore);
        let policy_semaphore = Arc::clone(&self.policy_semaphore);
        let fallback_metadata = Arc::clone(&self.fallback_metadata);
        let timeline = pending.timeline.clone();
        self.jobs.spawn(async move {
            tracing::event!(name: "metadata_task_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let active_fetch = pending.telemetry.enter();
            let result = if exact_document_lane {
                let version = pending
                    .exact_version
                    .as_deref()
                    .expect("exact-document lane requires an exact version");
                match try_fetch_exact_metadata_for_resolver(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    version,
                    &pending.policy,
                    ExactLaneOptions {
                        include_speculation: pending.include_speculation,
                        trace_metadata_fetches: pending.trace_metadata_fetches,
                        policy_semaphore: Some(&policy_semaphore),
                    },
                )
                .await
                {
                    ExactMetadataFetchOutcome::Hit(fetched) => {
                        drop(permit);
                        Ok(fetched)
                    }
                    ExactMetadataFetchOutcome::Refused(error)
                        if !pending.exact_is_preferred_only =>
                    {
                        drop(permit);
                        Err(error)
                    }
                    // Like a package without the version-document lane: one history
                    // fetch per package, hinted with the first pinned version, under
                    // the metadata and policy permits.
                    ExactMetadataFetchOutcome::ReleaseAgeUnproven => {
                        lpm_registry::timing::record_exact_document_policy_bypass();
                        drop(active_fetch);
                        let mut exact_permit = Some(permit);
                        let fallback = fallback_metadata.package(&pending.canonical);
                        let result = fallback
                            .get_or_try_init(|| async {
                                let metadata_permit =
                                    acquire_metadata_permit(&metadata_semaphore, &pending.telemetry)
                                        .await;
                                drop(exact_permit.take());
                                let _active_fetch = pending.telemetry.enter();
                                fetch_metadata_for_resolver_with_permit_and_exact(
                                    &pending.client,
                                    &pending.route_table,
                                    &pending.canonical,
                                    &pending.policy,
                                    pending.include_speculation,
                                    pending.trace_metadata_fetches,
                                    metadata_permit,
                                    &policy_semaphore,
                                    pending.exact_version.as_deref(),
                                )
                                .await
                            })
                            .await
                            .cloned();
                        drop(exact_permit);
                        result
                    }
                    outcome @ (ExactMetadataFetchOutcome::Fallback
                    | ExactMetadataFetchOutcome::Refused(_)) => {
                        let refused = match outcome {
                            ExactMetadataFetchOutcome::Refused(ResolveError::Registry {
                                failure: failure @ crate::RegistryFetchFailure::FirewallBlocked(_),
                                ..
                            }) => pending
                                .exact_version
                                .as_deref()
                                .and_then(|version| NpmVersion::parse(version).ok())
                                .map(|version| (version, failure)),
                            _ => None,
                        };
                        drop(active_fetch);
                        let mut exact_permit = Some(permit);
                        let fallback = fallback_metadata.package(&pending.canonical);
                        let result = fallback
                            .get_or_try_init(|| async {
                                let fallback_permit =
                                    acquire_metadata_permit(&metadata_semaphore, &pending.telemetry)
                                        .await;
                                drop(exact_permit.take());
                                let _fallback_permit = fallback_permit;
                                let _active_fetch = pending.telemetry.enter();
                                fetch_metadata_for_resolver_with_trace_detail(
                                    &pending.client,
                                    &pending.route_table,
                                    &pending.canonical,
                                    &pending.policy,
                                    pending.include_speculation,
                                    pending.trace_metadata_fetches,
                                )
                                .await
                            })
                            .await
                            .cloned()
                            .map(|mut fetched| {
                                if let Some(refused) = refused {
                                    fetched.refused_exact_version = Some(refused);
                                }
                                fetched
                            });
                        drop(exact_permit);
                        result
                    }
                }
            } else if let Some(range) = pending.preferred_range {
                let _permit = permit;
                fetch_preferred_metadata_for_resolver(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    &pending.policy,
                    pending.include_speculation,
                    pending.trace_metadata_fetches,
                    range,
                )
                .await
            } else {
                if pending.exact_version.is_some()
                    && reads_public_npm(&pending.client, &pending.route_table, &pending.canonical)
                    && (pending
                        .policy
                        .trust_policy_applies_to_package(&pending.canonical)
                        || pending
                            .policy
                            .release_times_needed_for_package(&pending.canonical))
                {
                    lpm_registry::timing::record_exact_document_policy_bypass();
                }
                fetch_metadata_for_resolver_with_permit_and_exact(
                    &pending.client,
                    &pending.route_table,
                    &pending.canonical,
                    &pending.policy,
                    pending.include_speculation,
                    pending.trace_metadata_fetches,
                    permit,
                    &policy_semaphore,
                    pending.exact_version.as_deref(),
                )
                .await
            };
            tracing::event!(name: "metadata_task_finished", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
            (
                MetadataFetchKey::for_request(
                    pending.canonical,
                    pending.exact_version,
                    &pending.client,
                    &pending.route_table,
                    &pending.policy,
                ),
                result,
            )
        }.instrument(timeline));
    }

    fn fill_available(&mut self) {
        while !self.pending.is_empty() {
            let permit = match Arc::clone(&self.semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(tokio::sync::TryAcquireError::NoPermits) => break,
                Err(tokio::sync::TryAcquireError::Closed) => {
                    panic!("metadata semaphore must outlive the resolver")
                }
            };
            let pending = self.pending.pop_next().expect("checked non-empty");
            self.spawn(pending, permit);
        }
        while !self.pending_exact_documents.is_empty() {
            let permit = match Arc::clone(&self.exact_document_semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(tokio::sync::TryAcquireError::NoPermits) => break,
                Err(tokio::sync::TryAcquireError::Closed) => {
                    panic!("exact document semaphore must outlive the resolver")
                }
            };
            let pending = self
                .pending_exact_documents
                .pop_next()
                .expect("checked non-empty");
            self.spawn(pending, permit);
        }
        self.drain_prefetch_pending();
        self.drain_stale_prefetch_pending();
    }

    async fn join_next(
        &mut self,
    ) -> Option<Result<(MetadataFetchKey, FetchResult), tokio::task::JoinError>> {
        loop {
            if let Some(ready) = self.ready.pop_front() {
                return Some(Ok(ready));
            }
            self.fill_available();
            if self.jobs.is_empty() && self.promoted_prefetches.is_empty() {
                if self.pending.is_empty() && self.pending_exact_documents.is_empty() {
                    return None;
                }
                let (pending, permit) = match (
                    self.pending.is_empty(),
                    self.pending_exact_documents.is_empty(),
                ) {
                    (false, true) => {
                        let permit = Arc::clone(&self.semaphore)
                            .acquire_owned()
                            .await
                            .expect("metadata semaphore must outlive the resolver");
                        (self.pending.pop_next().expect("checked non-empty"), permit)
                    }
                    (true, false) => {
                        let permit = Arc::clone(&self.exact_document_semaphore)
                            .acquire_owned()
                            .await
                            .expect("exact document semaphore must outlive the resolver");
                        (
                            self.pending_exact_documents
                                .pop_next()
                                .expect("checked non-empty"),
                            permit,
                        )
                    }
                    (false, false) => {
                        let metadata_permit = Arc::clone(&self.semaphore).acquire_owned();
                        let exact_document_permit =
                            Arc::clone(&self.exact_document_semaphore).acquire_owned();
                        tokio::select! {
                            permit = metadata_permit => (
                                self.pending.pop_next().expect("checked non-empty"),
                                permit.expect("metadata semaphore must outlive the resolver"),
                            ),
                            permit = exact_document_permit => (
                                self.pending_exact_documents.pop_next().expect("checked non-empty"),
                                permit.expect("exact document semaphore must outlive the resolver"),
                            ),
                        }
                    }
                    (true, true) => unreachable!("pending work was checked above"),
                };
                self.spawn(pending, permit);
            }
            tokio::select! {
                Some(joined) = self.jobs.join_next(), if !self.jobs.is_empty() => {
                    self.fill_available();
                    return Some(joined);
                }
                Some(seeded) = self.stale_seed_jobs.join_next(), if !self.stale_seed_jobs.is_empty() => {
                    if let Ok(seed) = seeded {
                        self.take_stale_seed(seed);
                    }
                    self.fill_available();
                }
                Some(joined) = self.prefetch_jobs.join_next(), if !self.prefetch_jobs.is_empty() => {
                    self.fill_available();
                    match joined {
                        Ok((canonical, result, is_plain_packument_prefetch)) => {
                            self.prefetch_inflight.remove(&canonical);
                            let revalidated_stale_entry =
                                self.stale_prefetch_inflight.remove(&canonical);
                            if let Some(promoted) = self.promoted_prefetches.remove(&canonical) {
                                let mut first_ready = None;
                                for item in promoted {
                                    // Deliver a failed speculative prefetch directly ONLY when
                                    // the prefetch itself ran the plain packument endpoint AND
                                    // the promoted demand is also a plain packument demand;
                                    // otherwise fall back to the demand's own fetch path so a
                                    // failing `/latest` or exact prefetch never fails resolution.
                                    let can_deliver = if result.is_ok() {
                                        prefetched_result_usable(
                                            &result,
                                            item.pending.exact_version.as_deref(),
                                            item.pending.preferred_range.as_ref(),
                                        )
                                    } else {
                                        is_plain_packument_prefetch
                                            && item.pending.exact_version.is_none()
                                            && item.pending.preferred_range.is_none()
                                    };
                                    if can_deliver {
                                        if first_ready.is_none() {
                                            first_ready = Some(item.request_key);
                                        } else {
                                            self.ready
                                                .push_back((item.request_key, result.clone()));
                                        }
                                    } else {
                                        self.enqueue_pending_demand(item.pending);
                                    }
                                }
                                if let Some(first_key) = first_ready {
                                    return Some(Ok((first_key, result)));
                                }
                            } else if revalidated_stale_entry {
                                if result.is_ok()
                                    && self.stale_prefetched_ready.len() < MAX_STALE_PREFETCHED_READY
                                {
                                    self.stale_prefetched_ready.insert(canonical, result);
                                }
                            } else if result.is_ok()
                                && self.prefetched_ready.len() < MAX_PREFETCHED_READY_CACHE
                            {
                                self.prefetched_ready.insert(canonical, result);
                            }
                        }
                        Err(join_error) => {
                            if !self.promoted_prefetches.is_empty() {
                                return Some(Err(join_error));
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn queued_len(&self) -> usize {
        self.pending.len() + self.pending_exact_documents.len()
    }

    #[cfg(test)]
    fn spawned_len(&self) -> usize {
        self.jobs.len()
    }

    fn is_empty(&self) -> bool {
        self.jobs.is_empty()
            && self.pending.is_empty()
            && self.pending_exact_documents.is_empty()
            && self.ready.is_empty()
            && self.promoted_prefetches.is_empty()
    }
}

/// A metadata permit, counting the wait in `telemetry` when none is free.
async fn acquire_metadata_permit(
    semaphore: &Arc<tokio::sync::Semaphore>,
    telemetry: &MetadataFetchTelemetry,
) -> tokio::sync::OwnedSemaphorePermit {
    match Arc::clone(semaphore).try_acquire_owned() {
        Ok(permit) => permit,
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            telemetry
                .semaphore_wait_count
                .fetch_add(1, Ordering::Relaxed);
            let wait_start = Instant::now();
            let permit = Arc::clone(semaphore)
                .acquire_owned()
                .await
                .expect("metadata semaphore must outlive the resolver");
            telemetry.record_wait_duration(wait_start.elapsed());
            permit
        }
        Err(tokio::sync::TryAcquireError::Closed) => {
            panic!("metadata semaphore must outlive the resolver")
        }
    }
}

#[cfg(test)]
mod metadata_fetch_scheduler_tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn failed_packument_fallback_does_not_poison_later_exact_requests() {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        crate::greedy::tests::reject_selected_histories(&server).await;
        Mock::given(method("GET"))
            .and(path_regex(r"/recovering/\d\.0\.0$"))
            .respond_with(ResponseTemplate::new(404))
            .expect(2)
            .mount(&server)
            .await;
        let calls = Arc::new(AtomicU64::new(0));
        let response_calls = Arc::clone(&calls);
        Mock::given(method("GET"))
            .and(path("/recovering"))
            .respond_with(move |_: &wiremock::Request| {
                if response_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    ResponseTemplate::new(200).set_body_string("{")
                } else {
                    ResponseTemplate::new(200)
                        .insert_header("Cache-Control", "no-store")
                        .set_body_json(serde_json::json!({
                            "name": "recovering",
                            "versions": {"2.0.0": {
                                "name": "recovering", "version": "2.0.0",
                                "dist": {"tarball": "https://example.invalid/recovering.tgz", "integrity": "sha512-test"}
                            }}
                        }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler = MetadataFetchScheduler::new(
            Arc::new(tokio::sync::Semaphore::new(1)),
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        scheduler.enqueue(
            &dispatch,
            CanonicalKey::npm("recovering"),
            Some("1.0.0".into()),
            false,
        );
        let (_, first) = scheduler.join_next().await.unwrap().unwrap();
        assert!(first.is_err());

        scheduler.enqueue(
            &dispatch,
            CanonicalKey::npm("recovering"),
            Some("2.0.0".into()),
            false,
        );
        let (_, second) = scheduler.join_next().await.unwrap().unwrap();
        assert!(
            second.is_ok(),
            "a later request must retry a failed fallback: {:?}",
            second.err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ten_thousand_requests_create_only_bounded_tokio_tasks() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let client = Arc::new(
            RegistryClient::new()
                .with_cache_dir(None)
                .clone_with_metadata_memory_cache(),
        );
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&semaphore), Arc::clone(&semaphore));
        for index in 0..10_000 {
            let package = format!("stress-package-{index}");
            scheduler.enqueue(&dispatch, CanonicalKey::npm(&package), None, false);
        }
        assert_eq!(scheduler.spawned_len(), 4);
        assert_eq!(scheduler.queued_len(), 9_996);
        scheduler.jobs.abort_all();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_documents_do_not_consume_large_packument_permits() {
        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(8));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler = MetadataFetchScheduler::new(
            Arc::clone(&metadata_semaphore),
            Arc::clone(&exact_document_semaphore),
        );

        for index in 0..10 {
            let packument = format!("packument-{index}");
            scheduler.enqueue(&dispatch, CanonicalKey::npm(&packument), None, false);
            let exact = format!("exact-{index}");
            scheduler.enqueue(
                &dispatch,
                CanonicalKey::npm(&exact),
                Some("1.0.0".to_string()),
                false,
            );
        }

        assert_eq!(scheduler.spawned_len(), 10);
        assert_eq!(scheduler.queued_len(), 10);
        scheduler.jobs.abort_all();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_document_fallback_waiters_keep_task_admission_bounded() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for shared_package in [false, true] {
            let server = MockServer::start().await;
            crate::greedy::tests::reject_selected_histories(&server).await;
            Mock::given(method("GET"))
                .and(path_regex(r"/bounded-[^/]+/1\.0\.[0-9]+$"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
            let exact_semaphore = Arc::new(tokio::sync::Semaphore::new(8));
            let _held = metadata_semaphore.acquire().await.unwrap();
            let telemetry = Arc::new(MetadataFetchTelemetry::default());
            let client = Arc::new(
                RegistryClient::new()
                    .with_npm_registry_url(server.uri())
                    .with_cache_dir(None),
            );
            let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
            let policy = ResolverPolicy::default();
            let dispatch = MetadataFetchDispatch {
                timeline: None,
                telemetry: &telemetry,
                client: &client,
                route_table: &route_table,
                policy: &policy,
                trace_metadata_fetches: false,

                replayed_failures: &AHashMap::new(),
            };
            let mut scheduler =
                MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_semaphore);
            for index in 0..100 {
                let name = if shared_package {
                    "bounded-shared".to_string()
                } else {
                    format!("bounded-{index}")
                };
                scheduler.enqueue(
                    &dispatch,
                    CanonicalKey::npm(&name),
                    Some(format!("1.0.{index}")),
                    false,
                );
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if server.received_requests().await.unwrap().len() == 8
                        && telemetry.active.load(Ordering::Relaxed) == 0
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("all exact requests must reach fallback waiting");
            scheduler.fill_available();
            assert_eq!(
                scheduler.spawned_len(),
                8,
                "fallback waiters must retain admission permits"
            );
            assert_eq!(scheduler.queued_len(), 92);
            scheduler.jobs.abort_all();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_document_fallback_waits_for_a_packument_permit() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        crate::greedy::tests::reject_selected_histories(&server).await;
        Mock::given(method("GET"))
            .and(path("/fallback/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "fallback",
                "version": "1.0.0",
                "dependencies": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/fallback"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "fallback",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "fallback",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/fallback-1.0.0.tgz",
                            "integrity": "sha512-fallback"
                        },
                        "dependencies": {}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let held_packument_permit = Arc::clone(&metadata_semaphore)
            .acquire_owned()
            .await
            .expect("metadata semaphore must be open");
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_document_semaphore);
        scheduler.enqueue(
            &dispatch,
            CanonicalKey::npm("fallback"),
            Some("1.0.0".to_string()),
            false,
        );

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), scheduler.join_next())
                .await
                .is_err(),
            "fallback must remain blocked while the packument lane is full"
        );
        drop(held_packument_permit);
        let (_, result) =
            tokio::time::timeout(std::time::Duration::from_secs(1), scheduler.join_next())
                .await
                .expect("fallback should finish after a packument permit is released")
                .expect("scheduler should return the fallback job")
                .expect("fallback task should join");
        result.expect("packument fallback should resolve");
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queued_prefetch_drains_when_permits_free_and_satisfies_matching_demand() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/queued-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "queued-pkg",
                "dist-tags": { "latest": "1.2.0" },
                "versions": {
                    "1.2.0": {
                        "name": "queued-pkg",
                        "version": "1.2.0",
                        "dist": {
                            "tarball": "https://example.invalid/queued-pkg-1.2.0.tgz",
                            "integrity": "sha512-queued"
                        },
                        "dependencies": {}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let held_permit_1 = Arc::clone(&metadata_semaphore)
            .acquire_owned()
            .await
            .unwrap();
        let held_permit_2 = Arc::clone(&metadata_semaphore)
            .acquire_owned()
            .await
            .unwrap();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_document_semaphore);

        let range = NpmRange::parse("^1.0.0").unwrap();
        assert!(scheduler.enqueue_prefetch(
            &dispatch,
            CanonicalKey::npm("queued-pkg"),
            None,
            Some(range.clone()),
            false,
        ));
        assert_eq!(scheduler.prefetch_pending.len(), 1);
        assert!(scheduler.prefetch_inflight.is_empty());

        drop(held_permit_1);
        drop(held_permit_2);
        scheduler.fill_available();
        assert!(scheduler.prefetch_pending.is_empty());
        assert_eq!(scheduler.prefetch_inflight.len(), 1);

        scheduler.enqueue_preferred(
            &dispatch,
            CanonicalKey::npm("queued-pkg"),
            None,
            false,
            Some(range),
        );
        let (_, result) = tokio::time::timeout(Duration::from_secs(2), scheduler.join_next())
            .await
            .expect("promoted prefetch should finish")
            .expect("scheduler item")
            .expect("task join");
        let fetched = result.expect("promoted prefetch result");
        assert!(fetched.info.version_view("1.2.0").is_some());
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn partial_preferred_prefetch_is_not_reused_for_full_history_demand() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/partial-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "partial-pkg",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "partial-pkg",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/partial-pkg-1.0.0.tgz",
                            "integrity": "sha512-p1"
                        },
                        "dependencies": {}
                    },
                    "2.0.0": {
                        "name": "partial-pkg",
                        "version": "2.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/partial-pkg-2.0.0.tgz",
                            "integrity": "sha512-p2"
                        },
                        "dependencies": {}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_document_semaphore);

        let partial_raw: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "partial-pkg",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "2.0.0": {
                        "name": "partial-pkg",
                        "version": "2.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/partial-pkg-2.0.0.tgz",
                            "integrity": "sha512-p2"
                        },
                        "dependencies": {}
                    }
                }
            }))
            .unwrap();
        let partial = parse_partial_fetched_metadata(partial_raw, false, false, []);
        scheduler
            .prefetched_ready
            .insert(CanonicalKey::npm("partial-pkg"), Ok(partial));

        // Full-history demand (preferred_range = None) must not reuse partial entry.
        scheduler.enqueue_preferred(
            &dispatch,
            CanonicalKey::npm("partial-pkg"),
            None,
            false,
            None,
        );
        let (_, result) = tokio::time::timeout(Duration::from_secs(2), scheduler.join_next())
            .await
            .expect("full fetch should complete")
            .expect("scheduler item")
            .expect("task join");
        let fetched = result.expect("full packument");
        assert!(fetched.info.versions_complete);
        assert!(fetched.info.version_view("1.0.0").is_some());
        assert!(fetched.info.version_view("2.0.0").is_some());
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_prefetch_reuses_cached_exact_version_without_fetching_packument() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/exact-dep/1.2.3"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_json(serde_json::json!({
                        "name": "exact-dep",
                        "version": "1.2.3",
                        "dist": {
                            "tarball": "https://example.invalid/exact-dep-1.2.3.tgz",
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        },
                        "dependencies": {}
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();

        // Cold run: populate only the exact-version cache entry via the exact-document lane.
        let cold_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let cold_outcome = try_fetch_exact_metadata_for_resolver(
            &cold_client,
            &route_table,
            &CanonicalKey::npm("exact-dep"),
            "1.2.3",
            &policy,
            ExactLaneOptions {
                include_speculation: false,
                trace_metadata_fetches: false,
                policy_semaphore: None,
            },
        )
        .await;
        assert!(matches!(cold_outcome, ExactMetadataFetchOutcome::Hit(_)));
        cold_client.flush_pending_cache_writes().await;

        // Warm run: fresh RegistryClient backed by the same disk cache. Speculative exact
        // prefetch must hit the exact-version cache rather than requesting the full packument.
        let warm_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            telemetry: &telemetry,
            client: &warm_client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_document_semaphore);

        assert!(scheduler.enqueue_prefetch(
            &dispatch,
            CanonicalKey::npm("exact-dep"),
            Some("1.2.3".to_string()),
            None,
            false,
        ));
        scheduler.enqueue_preferred(
            &dispatch,
            CanonicalKey::npm("exact-dep"),
            Some("1.2.3".to_string()),
            false,
            None,
        );

        let (_, result) = tokio::time::timeout(Duration::from_secs(2), scheduler.join_next())
            .await
            .expect("exact prefetch should complete")
            .expect("scheduler item")
            .expect("task join");
        let fetched = result.expect("exact prefetch result");
        assert!(fetched.info.version_view("1.2.3").is_some());
        server.verify().await;
    }

    #[test]
    fn foreign_platform_package_classifier_identifies_host_vs_foreign_binaries() {
        assert!(!is_likely_foreign_platform_package_for_host(
            "@next/swc-darwin-arm64",
            Some("darwin"),
            Some("arm64"),
        ));
        assert!(is_likely_foreign_platform_package_for_host(
            "@next/swc-win32-x64-msvc",
            Some("darwin"),
            Some("arm64"),
        ));
        assert!(is_likely_foreign_platform_package_for_host(
            "@esbuild/linux-arm64",
            Some("darwin"),
            Some("arm64"),
        ));
        assert!(is_likely_foreign_platform_package_for_host(
            "@esbuild/darwin-x64",
            Some("darwin"),
            Some("arm64"),
        ));
        assert!(!is_likely_foreign_platform_package_for_host(
            "@esbuild/linux-arm64",
            Some("linux"),
            Some("arm64"),
        ));
        assert!(!is_likely_foreign_platform_package_for_host(
            "@tailwindcss/oxide-wasm32-wasi",
            Some("darwin"),
            Some("arm64"),
        ));
        assert!(!is_likely_foreign_platform_package_for_host(
            "fsevents",
            Some("darwin"),
            Some("arm64"),
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn scheduler_prioritizes_host_packages_ahead_of_deferred_foreign_optional_packages() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let foreign_body = serde_json::json!({
            "name": "foreign-bin",
            "version": "1.0.0",
            "dist": {
                "tarball": format!("{}/foreign-bin/-/foreign-bin-1.0.0.tgz", server.uri()),
                "integrity": "sha512-foreign"
            }
        });
        let host_body = serde_json::json!({
            "name": "host-bin",
            "version": "1.0.0",
            "dist": {
                "tarball": format!("{}/host-bin/-/host-bin-1.0.0.tgz", server.uri()),
                "integrity": "sha512-host"
            }
        });
        Mock::given(method("GET"))
            .and(path("/foreign-bin/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(foreign_body))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/host-bin/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(host_body))
            .expect(1)
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().expect("cache dir");
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            timeline: None,
            client: &client,
            route_table: &route_table,
            telemetry: &telemetry,
            policy: &policy,
            trace_metadata_fetches: false,

            replayed_failures: &AHashMap::new(),
        };
        let metadata_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let exact_document_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let mut scheduler =
            MetadataFetchScheduler::new(Arc::clone(&metadata_semaphore), exact_document_semaphore);

        // Enqueue foreign first, then host: host must claim the single permit first.
        scheduler.enqueue_deferred(
            &dispatch,
            CanonicalKey::npm("foreign-bin"),
            Some("1.0.0".to_string()),
            false,
        );
        scheduler.enqueue(
            &dispatch,
            CanonicalKey::npm("host-bin"),
            Some("1.0.0".to_string()),
            false,
        );
        assert_eq!(scheduler.spawned_len(), 1);
        assert_eq!(scheduler.queued_len(), 1);

        let (first_key, first_res) =
            tokio::time::timeout(Duration::from_secs(2), scheduler.join_next())
                .await
                .expect("first fetch should complete")
                .expect("first item")
                .expect("first task join");
        assert!(first_res.is_ok());
        assert_eq!(first_key.canonical, CanonicalKey::npm("host-bin"));

        let (second_key, second_res) =
            tokio::time::timeout(Duration::from_secs(2), scheduler.join_next())
                .await
                .expect("second fetch should complete")
                .expect("second item")
                .expect("second task join");
        assert!(second_res.is_ok());
        assert_eq!(second_key.canonical, CanonicalKey::npm("foreign-bin"));
        server.verify().await;
    }
}

fn spawn_metadata_fetch_job(
    metadata_jobs: &mut MetadataFetchScheduler,
    dispatch: &MetadataFetchDispatch<'_>,
    canonical: CanonicalKey,
    exact_version: Option<String>,
    include_speculation: bool,
) {
    metadata_jobs.enqueue(dispatch, canonical, exact_version, include_speculation);
}

#[allow(clippy::too_many_arguments)]
fn prefetch_children_of_blocked_manifest(
    edges: &[Edge],
    canonical: &CanonicalKey,
    info: &Arc<CachedPackageInfo>,
    overrides: &OverrideSet,
    policy: &ResolverPolicy,
    extension_overlay: &crate::package_extensions::ExtendedManifestOverlay,
    shared_cache: &SharedCache,
    shared_fact_cache: Option<&SharedCache>,
    ordered_metadata: &OrderedMetadataFetches,
    metadata_jobs: &mut MetadataFetchScheduler,
    dispatch: &MetadataFetchDispatch<'_>,
    include_speculation: bool,
) {
    let info = extension_overlay.apply(canonical, Arc::clone(info));
    let mut queue: VecDeque<(CanonicalKey, Arc<CachedPackageInfo>, NpmVersion, u8)> =
        VecDeque::new();
    let mut visited: AHashSet<(CanonicalKey, NpmVersion)> = AHashSet::new();
    for edge in edges {
        let super::version::VersionPick::Picked(version) =
            super::version::find_best_version_with_policy_unprofiled(
                canonical,
                &info,
                &edge.range,
                policy,
            )
        else {
            continue;
        };
        if visited.insert((canonical.clone(), version.clone())) {
            queue.push_back((canonical.clone(), Arc::clone(&info), version, 0));
        }
    }

    const MAX_PREFETCH_WALK_NODES: usize = 64;
    const MAX_PREFETCH_WALK_EDGES: usize = 256;
    let mut dispatched = 0usize;
    let mut walked_nodes = 0usize;
    let mut walked_edges = 0usize;
    while let Some((_, current_info, current_version, depth)) = queue.pop_front() {
        if dispatched >= MAX_PREFETCH_PER_BLOCKED_CALL
            || walked_nodes >= MAX_PREFETCH_WALK_NODES
            || walked_edges >= MAX_PREFETCH_WALK_EDGES
        {
            break;
        }
        walked_nodes += 1;
        let Some(dependencies) =
            crate::effective_deps::effective_dependencies(&current_info, &current_version)
        else {
            continue;
        };
        for dep in dependencies {
            if dispatched >= MAX_PREFETCH_PER_BLOCKED_CALL
                || walked_edges >= MAX_PREFETCH_WALK_EDGES
            {
                break;
            }
            walked_edges += 1;
            if dep.bundled || dep.optional || super::version::is_workspace_specifier(dep.range) {
                continue;
            }
            let Ok(parsed_range) = NpmRange::parse_registry_spec(dep.range) else {
                continue;
            };
            let child_canonical = crate::effective_deps::effective_dependency_canonical_key(&dep);
            if !overrides.is_empty() && overrides.may_match_package(&child_canonical.to_string()) {
                continue;
            }
            if let Some(child_info) = cached_manifest_from_importer_or_facts(
                shared_cache,
                shared_fact_cache,
                &child_canonical,
            ) {
                let child_info = extension_overlay.apply(&child_canonical, child_info);
                if depth + 1 < MAX_PREFETCH_DEPTH
                    && let super::version::VersionPick::Picked(child_version) =
                        super::version::find_best_version_with_policy_unprofiled(
                            &child_canonical,
                            &child_info,
                            &parsed_range,
                            policy,
                        )
                    && visited.insert((child_canonical.clone(), child_version.clone()))
                {
                    queue.push_back((child_canonical, child_info, child_version, depth + 1));
                }
                continue;
            }
            if ordered_metadata.inflight().contains(&child_canonical)
                || ordered_metadata.has_committed(&child_canonical)
            {
                continue;
            }
            let child_exact = parsed_range.exact_version_ref().map(|v| v.to_string());
            let child_preferred = (child_exact.is_none()
                && !(policy.has_preferred_versions()
                    && policy.preferred_versions_for(&child_canonical).is_some())
                && exact_metadata_fast_path_eligible(
                    dispatch.client,
                    dispatch.route_table,
                    &child_canonical,
                    policy,
                )
                && parsed_range.dist_tag().is_none_or(|tag| tag == "latest"))
            .then_some(parsed_range);
            if metadata_jobs.enqueue_prefetch(
                dispatch,
                child_canonical,
                child_exact,
                child_preferred,
                include_speculation,
            ) {
                dispatched += 1;
            }
        }
    }
}

fn release_age_names_from_root_deps(
    root_deps: &HashMap<String, String>,
    policy: &ResolverPolicy,
) -> Vec<String> {
    if !policy.has_time_cutoff() {
        return Vec::new();
    }
    let mut names: Vec<String> = root_deps
        .iter()
        .filter_map(|(name, range)| {
            let candidate = crate::ranges::parse_npm_alias(range)
                .map_or_else(|| name.clone(), |alias| alias.target);
            let canonical = CanonicalKey::from_dep_name(&candidate);
            // The Worker answers range-aware batches with documents trimmed to
            // versions past the cutoff for the packages named here, so only
            // packages the age is enforced on may be named.
            if matches!(&canonical, CanonicalKey::Npm { .. })
                && policy.time_cutoff_applies_to_package(&canonical)
            {
                Some(candidate)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

fn worker_range_aware_batch_enabled() -> bool {
    std::env::var("LPM_WORKER_RANGE_AWARE_BATCH").as_deref() == Ok("1")
}

fn worker_streaming_batch_enabled() -> bool {
    std::env::var("LPM_WORKER_STREAMING_BATCH").as_deref() == Ok("1")
}

fn adjust_worker_specs_for_preferred_versions(
    specs: &mut Vec<(String, String)>,
    policy: &ResolverPolicy,
) {
    if !policy.has_preferred_versions() {
        return;
    }
    for (name, range) in specs.iter_mut() {
        let canonical = CanonicalKey::from_dep_name(name);
        let Some(shared) = policy.preferred_versions_for(&canonical) else {
            continue;
        };
        if policy.release_age_applies_to_package(&canonical)
            || policy.trust_policy_applies_to_package(&canonical)
        {
            continue;
        }
        let Ok(parsed) = NpmRange::parse_registry_spec(range) else {
            continue;
        };
        if parsed.exact_version().is_some() || parsed.dist_tag().is_some() {
            continue;
        }
        if let Some(version) = shared.iter().find(|v| parsed.satisfies(v)) {
            *range = version.to_string();
        }
    }
    let mut seen = AHashSet::with_capacity(specs.len());
    specs.retain(|spec| seen.insert(spec.clone()));
}

pub(super) fn adjust_root_worker_specs_for_preferred_versions(
    specs: &mut Vec<(String, String)>,
    root_deps: &HashMap<String, String>,
    policy: &ResolverPolicy,
) {
    if !policy.has_preferred_versions() {
        return;
    }
    if policy.direct_preferred_versions_fingerprint().is_none() {
        adjust_worker_specs_for_preferred_versions(specs, policy);
        return;
    }
    struct SpecDirectPins<'a> {
        pins: Vec<&'a NpmVersion>,
        has_unpinned: bool,
    }
    let mut direct_by_spec: HashMap<(String, String), SpecDirectPins<'_>> = HashMap::new();
    for (local_name, raw_range) in root_deps {
        let key = match crate::ranges::parse_npm_alias(raw_range) {
            Some(alias) => (alias.target, alias.range),
            None => (local_name.clone(), raw_range.clone()),
        };
        let entry = direct_by_spec.entry(key).or_insert_with(|| SpecDirectPins {
            pins: Vec::new(),
            has_unpinned: false,
        });
        if let Some(pin) = policy.direct_pin_for(local_name) {
            if !entry.pins.contains(&pin) {
                entry.pins.push(pin);
            }
        } else {
            entry.has_unpinned = true;
        }
    }
    let mut extra_specs: Vec<(String, String)> = Vec::new();
    for (name, range) in specs.iter_mut() {
        let canonical = CanonicalKey::from_dep_name(name);
        if policy.release_age_applies_to_package(&canonical)
            || policy.trust_policy_applies_to_package(&canonical)
        {
            continue;
        }
        let Ok(parsed) = NpmRange::parse_registry_spec(range) else {
            continue;
        };
        if parsed.exact_version().is_some() {
            continue;
        }
        let is_pure_tag = super::version::is_pure_dist_tag(&parsed);
        if let Some(entry) = direct_by_spec.get(&(name.clone(), range.clone()))
            && !entry.pins.is_empty()
        {
            let mut matched = entry.pins.iter().copied().filter(|pin| {
                if is_pure_tag {
                    policy.enforces_locked_versions()
                } else {
                    parsed.satisfies(pin)
                }
            });
            if entry.has_unpinned {
                // Keep the original range/dist-tag intact for the unpinned alias
                // and append every matched direct pin separately. Only skip the
                // shared preferred-version fallback when at least one direct pin
                // actually matched this spec.
                let mut any_matched = false;
                for pin in matched {
                    extra_specs.push((name.clone(), pin.to_string()));
                    any_matched = true;
                }
                if any_matched {
                    continue;
                }
            } else if let Some(first) = matched.next() {
                *range = first.to_string();
                for extra in matched {
                    extra_specs.push((name.clone(), extra.to_string()));
                }
                continue;
            }
        }
        if parsed.dist_tag().is_none()
            && let Some(version) = policy
                .preferred_versions_for(&canonical)
                .and_then(|list| list.iter().find(|v| parsed.satisfies(v)))
        {
            *range = version.to_string();
        }
    }
    specs.extend(extra_specs);
    let mut seen = AHashSet::with_capacity(specs.len());
    specs.retain(|spec| seen.insert(spec.clone()));
}

fn worker_package_specs_from_root_deps(
    root_deps: &HashMap<String, String>,
    route_table: &RouteTable,
) -> Vec<(String, String)> {
    let mut seen = AHashSet::with_capacity(root_deps.len());
    let mut specs = Vec::with_capacity(root_deps.len());
    for (name, range) in root_deps {
        let (package_name, package_range) = crate::ranges::parse_npm_alias(range).map_or_else(
            || (name.clone(), range.clone()),
            |alias| (alias.target, alias.range),
        );
        if !matches!(
            CanonicalKey::from_dep_name(&package_name),
            CanonicalKey::Npm { .. }
        ) {
            continue;
        }
        if !matches!(
            route_table.route_for_package(&package_name),
            UpstreamRoute::LpmWorker
        ) {
            continue;
        }
        if seen.insert((package_name.clone(), package_range.clone())) {
            specs.push((package_name, package_range));
        }
    }
    specs.sort();
    specs
}

fn worker_package_names_from_specs(package_specs: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = package_specs.iter().map(|(name, _)| name.clone()).collect();
    names.sort();
    names.dedup();
    names
}

fn covered_ranges_for_name(package_specs: &[(String, String)], name: &str) -> Vec<String> {
    package_specs
        .iter()
        .filter(|(spec_name, _)| spec_name == name)
        .map(|(_, range)| range.clone())
        .collect()
}

fn extend_covered_ranges_from_metadata(
    package_specs: &mut Vec<(String, String)>,
    metadata: &lpm_registry::PackageMetadata,
) {
    let mut bundled: AHashSet<&str> = AHashSet::new();
    for version in metadata.versions.values() {
        let bundle_slice = version.bundle_dependencies.as_slice();
        if bundle_slice.is_empty() {
            for (name, range) in &version.dependencies {
                push_covered_range(package_specs, name, range);
            }
            for (name, range) in &version.optional_dependencies {
                push_covered_range(package_specs, name, range);
            }
            continue;
        }
        if bundle_slice.len() <= 8 {
            for (name, range) in &version.dependencies {
                if !bundle_slice.iter().any(|b| b == name) {
                    push_covered_range(package_specs, name, range);
                }
            }
            for (name, range) in &version.optional_dependencies {
                if !bundle_slice.iter().any(|b| b == name) {
                    push_covered_range(package_specs, name, range);
                }
            }
            continue;
        }
        bundled.clear();
        bundled.extend(bundle_slice.iter().map(String::as_str));
        for (name, range) in &version.dependencies {
            if !bundled.contains(name.as_str()) {
                push_covered_range(package_specs, name, range);
            }
        }
        for (name, range) in &version.optional_dependencies {
            if !bundled.contains(name.as_str()) {
                push_covered_range(package_specs, name, range);
            }
        }
    }
}

fn push_covered_range(package_specs: &mut Vec<(String, String)>, name: &str, range: &str) {
    let (package_name, package_range) = crate::ranges::parse_npm_alias(range).map_or_else(
        || (name.to_string(), range.to_string()),
        |alias| (alias.target, alias.range),
    );
    if !matches!(
        CanonicalKey::from_dep_name(&package_name),
        CanonicalKey::Npm { .. }
    ) {
        return;
    }
    if package_specs.iter().any(|(existing_name, existing_range)| {
        existing_name == &package_name && existing_range == &package_range
    }) {
        return;
    }
    package_specs.push((package_name, package_range));
}

fn worker_package_specs_from_parked_edges(
    candidates: &[(CanonicalKey, String)],
    parked: &AHashMap<MetadataFetchKey, Vec<Edge>>,
) -> Vec<(String, String)> {
    let mut seen = AHashSet::with_capacity(candidates.len());
    let mut specs = Vec::with_capacity(candidates.len());
    for (canonical, name) in candidates {
        let Some(edges) = parked.get(&MetadataFetchKey::packument(canonical.clone())) else {
            continue;
        };
        for edge in edges {
            let range = edge.range.raw().to_string();
            if seen.insert((name.clone(), range.clone())) {
                specs.push((name.clone(), range));
            }
        }
    }
    specs
}

async fn hydrate_partial_worker_peer_cache(
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
    state: &ResolveState,
    trace_metadata_fetches: bool,
) -> Result<u64, ResolveError> {
    if state.peer_requirements.is_empty() {
        return Ok(0);
    }

    let declared = declared_roots(state);
    let mut grouped: AHashMap<CanonicalKey, Vec<&PeerRequirement>> = AHashMap::new();
    for req in &state.peer_requirements {
        if root_provides_peer(state, Some(&declared), req) {
            continue;
        }
        grouped.entry(req.canonical.clone()).or_default().push(req);
    }
    let mut canonicals: Vec<CanonicalKey> = grouped.keys().cloned().collect();
    canonicals.sort_by_key(|canonical| canonical.to_string());

    let mut fetched_count = 0;
    for canonical in canonicals {
        let CanonicalKey::Npm { name } = &canonical else {
            continue;
        };
        if !matches!(
            route_table.route_for_package(name),
            UpstreamRoute::LpmWorker
        ) {
            continue;
        }
        let Some(info) = shared_cache
            .get(&canonical)
            .map(|entry| entry.value().clone())
        else {
            continue;
        };
        let Some(reqs) = grouped.get(&canonical) else {
            continue;
        };
        if cached_info_satisfies_peer_requirements(&info, reqs) {
            continue;
        }
        let fetched = fetch_metadata_for_resolver_with_trace_detail(
            client,
            route_table,
            &canonical,
            policy,
            false,
            trace_metadata_fetches,
        )
        .await?;
        crate::provider::insert_or_merge_cached_package_info(shared_cache, canonical, fetched.info);
        fetched_count += 1;
    }
    Ok(fetched_count)
}

fn cached_info_satisfies_peer_requirements(
    info: &CachedPackageInfo,
    reqs: &[&PeerRequirement],
) -> bool {
    info.versions.iter().any(|version| {
        reqs.iter()
            .all(|req| info.range_satisfies(&req.range, version))
            && (!info.has_platform_metadata()
                || info
                    .platform_is_compatible(&version.to_string())
                    .unwrap_or(true))
    })
}

/// Fused dispatcher: greedy resolver IS the fetch dispatcher. Replaces the
/// walker + resolver two-task model with a single tokio task that drains
/// its work queue synchronously, parks edges on cache misses, and resumes
/// them on manifest land.
///
/// **Three-step loop:**
///
/// - **Queue drain.** Fully synchronous; no `await`.
///   Each edge: cache hit → `process_edge` inline (allocates a node
///   and pushes the new node's child deps as fresh edges); cache miss
///   → park edge by canonical and spawn one fetch per canonical
///   (deduped via the `inflight` set so two parents asking for the
///   same canonical don't double-fetch).
///
/// - **Termination.** Loop exits when both `task_queue` is
///   empty AND `metadata_jobs` has no pending jobs. The invariant
///   `parked.is_empty()` is asserted at this boundary: every parked
///   edge has a corresponding canonical in `inflight`, which mirrors
///   `metadata_jobs`'s pending set, so an empty `metadata_jobs`
///   implies an empty `parked`.
///
/// - **Bounded await.** When neither queue is empty AND no
///   work is locally drainable, await `metadata_jobs.join_next()`.
///   On manifest land: parse, forward raw metadata to install.rs's
///   speculation dispatcher via `spec_tx`, insert into `shared_cache`,
///   and resume parked edges in stable `(parent_id, local_name)` order
///   so multi-version dedupe stays deterministic across runs.
///
/// **Concurrency caps.** `npm_fanout` gates full packuments. Exact npm
/// version documents use a separate command-scoped pool widened by a bounded
/// factor because they decode one candidate rather than a package history.
/// Tarball downloads run later in install.rs unless a caller explicitly
/// supplies a speculation channel.
///
/// **Counters.** `dispatcher_rpc_count`, `inflight_high_water`,
/// `parked_max_depth`, `tarball_dispatched_count`, and
/// `peer_prefetch_count` (speculative peer prefetch) are populated on
/// `ResolveResult.stage_timing` for `--json` consumption under
/// `timing.resolve.dispatcher.*`. `walker_rpc_count` and
/// `escape_hatch_rpc_count` are zero on the fusion arm by construction
/// (no walker → no escape-hatch path).
/// **`auto_install_peers`** — see the doc on [`resolve_greedy`] for
/// the contract. Same semantic on the fused arm.
#[allow(clippy::too_many_arguments)] // mirrors resolve_with_shared_cache's plumbing surface
pub fn resolve_greedy_fused(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    auto_install_peers: bool,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    resolve_greedy_fused_with_cache(
        client,
        dependencies,
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
    )
}

#[allow(clippy::too_many_arguments)] // mirrors resolve_greedy_fused plus an install-owned cache
pub fn resolve_greedy_fused_with_cache(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    resolve_greedy_fused_with_cache_options(
        client,
        dependencies,
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_with_cache_options(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    resolve_greedy_fused_with_cache_options_and_policy(
        client,
        dependencies,
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
        include_optional_dependencies,
        ResolverPolicy::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_with_cache_options_and_policy(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        dependencies,
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
        include_optional_dependencies,
        policy,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_with_cache_options_and_policy_roots(
    client: Arc<RegistryClient>,
    root_dependencies: crate::resolve::RootDependencies,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
        client,
        root_dependencies,
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
        include_optional_dependencies,
        policy,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_with_cache_options_policy_and_selected_events(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
    selected_package_tx: Option<tokio::sync::mpsc::Sender<SelectedPackageEvent>>,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
        client,
        crate::resolve::RootDependencies::required(dependencies),
        overrides,
        route_table,
        npm_fanout,
        spec_tx,
        shared_cache,
        auto_install_peers,
        include_optional_dependencies,
        policy,
        selected_package_tx,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    skip_all,
    name = "resolve_greedy_fused",
    level = "debug",
    fields(n_deps = root_dependencies.dependencies.len(), npm_fanout)
)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "resolver",
    skip_all
)]
pub fn resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
    client: Arc<RegistryClient>,
    root_dependencies: crate::resolve::RootDependencies,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
    selected_package_tx: Option<tokio::sync::mpsc::Sender<SelectedPackageEvent>>,
    shared_fact_cache: Option<SharedCache>,
    shared_metadata_concurrency: Option<SharedMetadataConcurrency>,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        let mut memory = PassMemory::default();
        if !commit_in_arrival_order(&policy) {
            return resolve_fused_pass(
                client,
                root_dependencies,
                overrides,
                route_table,
                npm_fanout,
                spec_tx,
                shared_cache,
                auto_install_peers,
                include_optional_dependencies,
                policy,
                selected_package_tx,
                shared_fact_cache,
                shared_metadata_concurrency,
                &mut memory,
                false,
            )
            .await;
        }
        // Held until the outcome, so a failed first pass doesn't close the
        // install's streams while the rerun decides which failure to report.
        let _held_senders = (spec_tx.clone(), selected_package_tx.clone());
        let arrival = resolve_fused_pass(
            Arc::clone(&client),
            root_dependencies.clone(),
            overrides.clone(),
            route_table.clone(),
            npm_fanout,
            spec_tx,
            Arc::clone(&shared_cache),
            auto_install_peers,
            include_optional_dependencies,
            policy.clone(),
            selected_package_tx,
            shared_fact_cache.clone(),
            shared_metadata_concurrency.clone(),
            &mut memory,
            true,
        )
        .await;
        let arrival_error = match arrival {
            Ok(result) => return Ok(result),
            Err(error)
                if !memory.failed_at_fixed_point && rerun_failure_in_request_order(&error) =>
            {
                error
            }
            Err(error) => return Err(error),
        };
        // Which failure commits first follows the order answers arrived in, so
        // the pass runs again in request order and reports the failure that
        // order reaches first. It replays the first pass's failed requests and
        // reads its cached and refreshed metadata; it announces nothing, since
        // the install has already acted on the first pass's announcements and
        // its streaming firewall check sees only those.
        let request_order = resolve_fused_pass(
            client,
            root_dependencies,
            overrides,
            route_table,
            npm_fanout,
            None,
            shared_cache,
            auto_install_peers,
            include_optional_dependencies,
            policy,
            None,
            shared_fact_cache,
            shared_metadata_concurrency,
            &mut memory,
            false,
        )
        .await;
        Err(failure_after_request_order_rerun(
            arrival_error,
            request_order,
            memory.new_failures == 0 && memory.refreshes.new_failures == 0,
        ))
    })
}

/// Like [`resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots`]
/// for a caller that discards a failure and falls back to another
/// resolution: a failed pass returns at once, without the request-order
/// rerun that only decides which failure to report.
#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_attempt_roots(
    client: Arc<RegistryClient>,
    root_dependencies: crate::resolve::RootDependencies,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
    shared_fact_cache: Option<SharedCache>,
    shared_metadata_concurrency: Option<SharedMetadataConcurrency>,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        let arrival_order = commit_in_arrival_order(&policy);
        resolve_fused_pass(
            client,
            root_dependencies,
            overrides,
            route_table,
            npm_fanout,
            None,
            shared_cache,
            auto_install_peers,
            include_optional_dependencies,
            policy,
            None,
            shared_fact_cache,
            shared_metadata_concurrency,
            &mut PassMemory::default(),
            arrival_order,
        )
        .await
    })
}

/// The failure a failed arrival-order pass reports once request order has
/// run. The rerun's failure counts only when it met no fetch failure the
/// first pass hadn't, and isn't a cancellation or an internal error; a
/// rerun that succeeds was never announced, so it never stands in for the
/// failure.
pub(super) fn failure_after_request_order_rerun<T>(
    arrival_error: ResolveError,
    request_order: Result<T, ResolveError>,
    replayed_faithfully: bool,
) -> ResolveError {
    match request_order {
        Err(request_order_error)
            if replayed_faithfully
                && !matches!(
                    request_order_error,
                    ResolveError::Cancelled(_) | ResolveError::Internal(_)
                ) =>
        {
            request_order_error
        }
        _ => arrival_error,
    }
}

/// Whether the failure of an arrival-order pass can depend on the order
/// answers arrived in, and so runs again in request order. Transient network
/// and session failures return at once, since a second pass would wait out
/// the same outage or ask for credentials again; the peer drain's failures
/// come from the complete graph in sorted order, and a cancellation or an
/// internal error isn't about the graph.
pub(super) fn rerun_failure_in_request_order(error: &ResolveError) -> bool {
    match error {
        ResolveError::Resolution(_)
        | ResolveError::NoSolution(_)
        | ResolveError::DependencyFetch { .. }
        | ResolveError::PackageNotFound { .. }
        | ResolveError::VersionChoice { .. } => true,
        ResolveError::Registry { failure, .. } => match failure {
            crate::RegistryFetchFailure::FirewallBlocked(_) => true,
            crate::RegistryFetchFailure::Http(answer) => {
                (400..500).contains(&answer.status) && !matches!(answer.status, 408 | 429)
            }
            crate::RegistryFetchFailure::AuthRequired
            | crate::RegistryFetchFailure::CiReadExchangeFailed(_)
            | crate::RegistryFetchFailure::SessionExpired
            | crate::RegistryFetchFailure::EnvTokenRejected
            | crate::RegistryFetchFailure::RateLimited { .. }
            | crate::RegistryFetchFailure::Network(_) => false,
        },
        ResolveError::PeerConflict { .. }
        | ResolveError::InvalidPeerRange { .. }
        | ResolveError::PackageExtensionConflict { .. }
        | ResolveError::Cancelled(_)
        | ResolveError::Internal(_) => false,
    }
}

/// One resolution pass, committing metadata in arrival order when
/// `arrival_order`, else in request order, sharing `memory` with the other
/// passes of the same resolution.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_fused_pass(
    client: Arc<RegistryClient>,
    root_dependencies: crate::resolve::RootDependencies,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    spec_tx: Option<tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
    selected_package_tx: Option<tokio::sync::mpsc::Sender<SelectedPackageEvent>>,
    shared_fact_cache: Option<SharedCache>,
    shared_metadata_concurrency: Option<SharedMetadataConcurrency>,
    memory: &mut PassMemory,
    arrival_order: bool,
) -> Result<ResolveResult, ResolveError> {
    let npm_fanout = npm_fanout.clamp(1, crate::MAX_NPM_FANOUT);
    let pass_start = Instant::now();

    // Reset profiling accumulators so substage telemetry zeroes correctly
    // across back-to-back installs in the same process (rare, but bench
    // harnesses do it).
    crate::profile::reset_all();
    lpm_registry::timing::reset();
    let trace_metadata_fetches = lpm_registry::timing::metadata_fetch_detail_enabled();
    let range_aware_worker_batch = worker_range_aware_batch_enabled();

    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        root_dependencies,
        overrides,
        include_optional_dependencies,
        policy.clone(),
    );
    state.set_selected_package_tx(selected_package_tx);
    state.seed_root_edges()?;
    let mut pending_root_constraints =
        PendingRootConstraints::from_task_queue(&state.task_queue, &state.undeclared_root_names);
    let worker_batch_disabled = AtomicBool::new(false);
    let release_age_all_packages = policy.release_age_checks_all_packages();
    let release_age_package_names = if release_age_all_packages {
        Vec::new()
    } else {
        release_age_names_from_root_deps(&state.root_deps, &policy)
    };
    let release_age_cutoff_unix = policy.effective_global_time_cutoff_unix();
    let mut tree_status_cache = super::tree_policy::TreeStatusCache::default();
    // Hydration runs once per request, and once more when other answers merge
    // in versions it hadn't seen; a request that still lacks the metadata a
    // policy needs after that would only read the same answer forever.
    let mut hydration_attempts: AHashMap<MetadataFetchKey, u8> = AHashMap::new();

    // Loop-local state, owned by this single task. No Arcs needed
    // around `inflight` / `parked` because they never cross task
    // boundaries — only the spawn closures own clones of the
    // canonicals they're fetching.
    let dispatcher_concurrency_shared = shared_metadata_concurrency.is_some();
    let metadata_concurrency =
        shared_metadata_concurrency.unwrap_or_else(|| SharedMetadataConcurrency::new(npm_fanout));
    let metadata_sem = metadata_concurrency.semaphore();
    let policy_sem = metadata_concurrency.policy_semaphore();
    let exact_document_sem = metadata_concurrency.exact_document_semaphore();
    let extension_overlay = Arc::new(crate::package_extensions::ExtendedManifestOverlay::new(
        policy.package_extensions().cloned(),
    ));
    let tree_provider = FusedTreeProvider {
        client: &client,
        route_table: &route_table,
        shared_cache: &shared_cache,
        shared_fact_cache: shared_fact_cache.as_ref(),
        policy: &policy,
        extension_overlay: &extension_overlay,
        metadata_sem: &metadata_sem,
        policy_sem: &policy_sem,
        spec_tx: spec_tx.as_ref(),
        dispatcher_rpc_count: AtomicU64::new(0),
        tarball_dispatched_count: AtomicU64::new(0),
        worker_batch_disabled: &worker_batch_disabled,
        release_age_package_names: &release_age_package_names,
        release_age_all_packages,
        trace_metadata_fetches,
    };
    let metadata_fetch_telemetry = Arc::new(MetadataFetchTelemetry::default());
    let timeline = tracing::enabled!(target: "lpm_install_timeline", tracing::Level::DEBUG)
        .then(|| Arc::new(MetadataTimeline::default()));
    memory.new_failures = 0;
    memory.refreshes.begin_pass();
    let replayed_failures = memory.failed_fetches.clone();
    let replayed_exhausted_hydrations = memory.exhausted_hydrations.clone();
    let metadata_dispatch = MetadataFetchDispatch {
        timeline: timeline.as_deref(),
        telemetry: &metadata_fetch_telemetry,
        client: &client,
        route_table: &route_table,
        policy: &policy,
        trace_metadata_fetches,
        replayed_failures: &replayed_failures,
    };

    // Counters. Declared here so the Worker root pre-batch below can
    // update them before the main loop starts.
    let mut dispatcher_rpc_count: u64 = 0;
    let mut pending_high_water: u64 = 0;
    let mut tarball_dispatched_count: u64 = 0;
    let mut parked_max_depth: u32 = 0;
    // Speculative peer-manifest fetches dispatched concurrent with
    // regular dep dispatch. Bumped by the peer-prefetch step; surfaces on
    // `StageTiming.peer_prefetch_count`.
    let mut peer_prefetch_count: u64 = 0;
    let mut tree_policy_ns = 0u64;
    let policy_hydration_ns = 0u64;
    let mut manifest_wait_ns = 0u64;
    let mut edge_drain_ns = 0u64;

    // Pre-size both maps to the expected steady-state cardinality.
    // For bench/fixture-large (266 transitive packages) the default-
    // sized HashMap rehashes ~5-7 times growing from 0 → 266; samply
    // surfaced `hashbrown::reserve_rehash` at ~6.7 % of cold-install
    // CPU. `npm_fanout` (the metadata-semaphore size) is the closest
    // proxy for "how many manifests this resolver might
    // track simultaneously" without threading a dependency-count estimate
    // through. Slight over-allocation is cheaper than rehashing.
    let mut ordered_metadata = OrderedMetadataFetches::with_capacity(npm_fanout);
    ordered_metadata.timeline = timeline.clone();
    ordered_metadata.arrival = arrival_order;
    let mut parked: AHashMap<MetadataFetchKey, Vec<Edge>> = AHashMap::with_capacity(npm_fanout);
    let mut preferred_range_attempted: AHashSet<CanonicalKey> = AHashSet::new();
    let mut counted_metadata_edge_misses =
        trace_metadata_fetches.then(|| AHashSet::with_capacity(npm_fanout));
    let mut metadata_jobs = MetadataFetchScheduler::with_policy_semaphore(
        Arc::clone(&metadata_sem),
        exact_document_sem,
        Arc::clone(&policy_sem),
        metadata_concurrency.revalidation_semaphore(),
    );
    let mut worker_batch_stream = None;
    let mut worker_batch_stream_package_specs: Vec<(String, String)> = Vec::new();
    let mut worker_stream_can_batch_waiting = false;
    let mut worker_stream_waiting: AHashSet<CanonicalKey> = AHashSet::with_capacity(npm_fanout);
    let revalidated_peers: Arc<parking_lot::Mutex<AHashSet<CanonicalKey>>> =
        Arc::new(parking_lot::Mutex::new(AHashSet::new()));
    let peer_exact_fallback_tried: Arc<parking_lot::Mutex<AHashSet<(CanonicalKey, NpmVersion)>>> =
        Arc::new(parking_lot::Mutex::new(AHashSet::new()));

    let mut seeded_root_names = AHashSet::with_capacity(state.root_deps.len());
    for (local_name, range) in &state.root_deps {
        let name = crate::ranges::parse_npm_alias(range)
            .map_or_else(|| local_name.clone(), |alias| alias.target);
        if !seeded_root_names.insert(name.clone()) {
            continue;
        }
        let route = route_table.route_for_package(&name);
        let Some(metadata) = client.npm_metadata_memory_cache(&name, &route) else {
            continue;
        };
        let canonical = CanonicalKey::from_dep_name(&name);
        let fetched = parse_borrowed_fetched_metadata(
            metadata.as_ref(),
            spec_tx.is_some(),
            trace_metadata_fetches,
        );
        let FetchedMetadata {
            speculation, info, ..
        } = fetched;
        insert_or_merge_cached_package_info(&shared_cache, canonical.clone(), info);
        if let (Some(tx), Some(speculation)) = (spec_tx.as_ref(), speculation)
            && tx.try_send((canonical.to_string(), speculation)).is_ok()
        {
            tarball_dispatched_count += 1;
        }
    }

    // Pre-batch root deps routed through the LPM Worker in one round trip
    // before the main fetch loop. Without this, each such dep would
    // fire its own [`fetch_metadata_raw`] call inside the dispatcher
    // (~one RPC per package). The walker arm in `walker.rs` already
    // batches Worker-routed names; this pre-pass brings the fused arm to
    // parity and gives Worker-routed npm roots the same metadata fast path.
    //
    // Why pre-resolve, not inside the loop:
    //   - The `shared_cache` fast-path at the top of the queue-drain step short-
    //     circuits any edge whose canonical is already cached, so
    //     populating it BEFORE [`seed_root_edges`]'s edges drain
    //     turns N Worker RPCs into 1.
    //   - `batch_metadata_deep` can return transitive metadata too, so
    //     returned manifests are cached even when they were not direct
    //     roots.
    //
    // Failure-mode contract:
    //   - On batch error (auth/network/server fault), fall through
    //     silently — each root dep will be fetched
    //     individually by the main loop. Slower but correct.
    //   - On per-name parse failure (server returned something we
    //     can't interpret as a CanonicalKey), skip that entry and
    //     let the main loop refetch it.
    let prefer_offline = client.prefer_offline();
    let mut worker_root_package_specs = if range_aware_worker_batch {
        let mut specs: Vec<(String, String)> =
            worker_package_specs_from_root_deps(&state.root_deps, &route_table)
                .into_iter()
                .filter(|(name, range)| {
                    !shared_cache.contains_key(&CanonicalKey::from_dep_name(name))
                        && (policy.resolution_mode() != crate::policy::ResolutionMode::LowestDirect
                            || state.promoted_non_direct_names.contains(name)
                            || state.undeclared_root_names.contains(name)
                            || state.promoted_source_parents.contains_key(name)
                            || NpmRange::parse_registry_spec(range).is_ok_and(|parsed| {
                                parsed.exact_version().is_some() || parsed.dist_tag().is_some()
                            }))
                })
                .collect();
        adjust_root_worker_specs_for_preferred_versions(&mut specs, &state.root_deps, &policy);
        specs
    } else {
        Vec::new()
    };
    let worker_root_names: Vec<String> = if range_aware_worker_batch {
        let names = worker_package_names_from_specs(&worker_root_package_specs);
        if prefer_offline && !names.is_empty() {
            let uncached: AHashSet<String> = client
                .filter_uncached_worker_names(names)
                .await
                .into_iter()
                .collect();
            worker_root_package_specs.retain(|(name, _)| uncached.contains(name));
            worker_package_names_from_specs(&worker_root_package_specs)
        } else {
            names
        }
    } else {
        let mut names: Vec<_> = state
            .root_deps
            .iter()
            .map(|(name, range)| {
                crate::ranges::parse_npm_alias(range)
                    .map_or_else(|| name.clone(), |alias| alias.target)
            })
            .filter(|name| {
                !shared_cache.contains_key(&CanonicalKey::from_dep_name(name))
                    && matches!(
                        route_table.route_for_package(name),
                        UpstreamRoute::LpmWorker
                    )
            })
            .collect();
        names.sort();
        names.dedup();
        if prefer_offline && !names.is_empty() {
            client.filter_uncached_worker_names(names).await
        } else {
            names
        }
    };
    let streaming_worker_batch = range_aware_worker_batch
        && worker_streaming_batch_enabled()
        && !worker_root_package_specs.is_empty();
    if !worker_root_names.is_empty() {
        record_pending_high_water(&mut pending_high_water, worker_root_names.len());
        if streaming_worker_batch {
            match client
                .batch_metadata_deep_with_release_age_packages_and_package_specs_stream(
                    &worker_root_names,
                    &release_age_package_names,
                    release_age_all_packages,
                    &worker_root_package_specs,
                    release_age_cutoff_unix,
                )
                .await
            {
                Ok(stream) => {
                    dispatcher_rpc_count += 1;
                    worker_batch_stream = Some(stream);
                    worker_batch_stream_package_specs = worker_root_package_specs.clone();
                    worker_stream_can_batch_waiting = true;
                }
                Err(e) => {
                    worker_batch_disabled.store(true, Ordering::Relaxed);
                    tracing::debug!(
                        "greedy-fusion: streaming Worker pre-batch failed to open ({} names): {e} \
                         — falling back to per-package dispatch",
                        worker_root_names.len()
                    );
                }
            }
        } else {
            let batch_result = if worker_root_package_specs.is_empty() {
                client
                    .batch_metadata_deep_with_release_age_packages(
                        &worker_root_names,
                        &release_age_package_names,
                        release_age_all_packages,
                    )
                    .await
            } else {
                client
                    .batch_metadata_deep_with_release_age_packages_and_package_specs(
                        &worker_root_names,
                        &release_age_package_names,
                        release_age_all_packages,
                        &worker_root_package_specs,
                        release_age_cutoff_unix,
                    )
                    .await
            };
            match batch_result {
                Ok(batch) => {
                    // One actual HTTP round trip regardless of
                    // batch.len(). The dispatcher_rpc_count metric tracks
                    // RPCs (not packages); record exactly 1 for the batch
                    // — keeps the metric semantics stable across arms.
                    dispatcher_rpc_count += 1;
                    let mut batch_package_specs = worker_root_package_specs.clone();
                    for meta in batch.values() {
                        extend_covered_ranges_from_metadata(&mut batch_package_specs, meta);
                    }
                    for (name, meta) in batch {
                        let canonical = crate::package::CanonicalKey::from_dep_name(&name);
                        if matches!(canonical, crate::package::CanonicalKey::Root) {
                            continue;
                        }
                        if !matches!(
                            route_table.route_for_package(&name),
                            UpstreamRoute::LpmWorker
                        ) {
                            continue;
                        }
                        let fetched = if worker_root_package_specs.is_empty() {
                            parse_fetched_metadata(meta, spec_tx.is_some(), trace_metadata_fetches)
                        } else {
                            parse_partial_fetched_metadata(
                                meta,
                                spec_tx.is_some(),
                                trace_metadata_fetches,
                                covered_ranges_for_name(&batch_package_specs, &name),
                            )
                        };
                        let FetchedMetadata {
                            speculation, info, ..
                        } = fetched;
                        insert_or_merge_cached_package_info(&shared_cache, canonical.clone(), info);
                        if let (Some(tx), Some(speculation)) = (spec_tx.as_ref(), speculation)
                            && tx.try_send((canonical.to_string(), speculation)).is_ok()
                        {
                            tarball_dispatched_count += 1;
                        }
                    }
                }
                Err(e) => {
                    worker_batch_disabled.store(true, Ordering::Relaxed);
                    tracing::debug!(
                        "greedy-fusion: Worker pre-batch failed ({} names): {e} \
                         — falling back to per-package dispatch",
                        worker_root_names.len()
                    );
                }
            }
        }
    }
    struct LocalWaveProbeCandidate {
        request: MetadataFetchKey,
        canonical: CanonicalKey,
        package_name: String,
        exact_version: Option<String>,
        exact_is_preferred_only: bool,
        include_speculation: bool,
        preferred_range: Option<NpmRange>,
        defer_foreign_optional: bool,
        seed_range: Option<NpmRange>,
        seed_is_direct: bool,
        query: crate::provider::ProjectionQuery,
        try_preferred: bool,
        required_range: Option<NpmRange>,
    }

    let mut peer_prefetch_cursor = 0usize;
    loop {
        let mut worker_batch_candidates: Vec<(CanonicalKey, String)> = Vec::new();
        let mut local_wave_probes: Vec<LocalWaveProbeCandidate> = Vec::new();
        let cache_dir_empty_or_missing = client.cache_dir_is_empty_or_missing();
        let edge_drain_started = trace_metadata_fetches.then(Instant::now);

        // ── Drain `task_queue` synchronously ─────────────────────
        while let Some(edge) = state.task_queue.pop_front() {
            let Some(edge) = pending_root_constraints.defer_if_root_pending(edge) else {
                continue;
            };
            // Cache hit fast-path. Hot path; one DashMap lookup +
            // refcount bump on the Arc<CachedPackageInfo>. The shard
            // lock is released before `process_edge` mutates state.
            if let Some(info_arc) = cached_manifest_from_importer_or_facts(
                &shared_cache,
                shared_fact_cache.as_ref(),
                &edge.canonical,
            ) {
                let overrides_match = !state.overrides.is_empty()
                    && state
                        .overrides
                        .may_match_package(edge.canonical.as_canonical_cow().as_ref());
                let is_direct_edge = super::edge::is_direct_manifest_edge(&edge, &state);
                let prefer_lowest_edge = super::edge::edge_prefers_lowest(&edge, &state)
                    && edge.range.dist_tag().is_none();
                let preferred_candidate = if policy.has_preferred_versions() {
                    let direct_pick = is_direct_edge
                        .then(|| policy.direct_pin_for(&edge.local_name))
                        .flatten()
                        .filter(|v| {
                            (if super::version::is_pure_dist_tag(&edge.range) {
                                policy.enforces_locked_versions()
                            } else {
                                edge.range.satisfies(v)
                            }) && !info_arc.is_version_refused(v)
                        });
                    let edge_pin_pick = (!is_direct_edge && edge.parent != 0)
                        .then(|| {
                            let parent_node = &state.nodes[edge.parent as usize];
                            let allow_transitive_tag =
                                super::version::is_pure_dist_tag(&edge.range)
                                    && policy.allows_transitive_tag_pin(
                                        &parent_node.canonical,
                                        &parent_node.version,
                                        &edge.local_name,
                                    );
                            (edge.range.dist_tag().is_none() || allow_transitive_tag).then(
                                || {
                                    policy.edge_pins_for_edge(
                                        &parent_node.canonical,
                                        &parent_node.version,
                                        &edge.local_name,
                                        state.edge_canonical_hops_for(&edge),
                                        &edge.canonical,
                                    )
                                },
                            )?
                        })
                        .flatten()
                        .and_then(|list| {
                            list.iter().find(|v| {
                                super::version::transitive_pin_matches_raw(&edge.range, v, &policy)
                                    && !info_arc.is_version_refused(v)
                            })
                        });
                    direct_pick.or(edge_pin_pick).or_else(|| {
                        if edge.range.dist_tag().is_some() {
                            return None;
                        }
                        let is_usable = |v: &&NpmVersion| {
                            edge.range.satisfies(v) && !info_arc.is_version_refused(v)
                        };
                        policy
                            .preferred_versions_for(&edge.canonical)
                            .and_then(|list| {
                                if prefer_lowest_edge {
                                    list.iter().rev().find(is_usable)
                                } else {
                                    list.iter().find(is_usable)
                                }
                            })
                    })
                } else {
                    None
                };
                let preferred_locked_edge = preferred_candidate.is_some();
                let preferred_locked_covered = preferred_candidate.is_some_and(|candidate| {
                    info_arc.contains_version(candidate)
                        && !info_arc.needs_release_time_metadata(&edge.canonical, &policy)
                        && !info_arc.needs_trust_metadata(&edge.canonical, &policy)
                        && crate::provider::release_age_status_for_version_unprofiled(
                            &edge.canonical,
                            &info_arc,
                            candidate,
                            &policy,
                        ) == crate::ReleaseTimeStatus::Allowed
                        && crate::provider::trust_downgrade_violation_unprofiled(
                            &edge.canonical,
                            &info_arc,
                            candidate,
                            &policy,
                        )
                        .is_none()
                });
                let preferred_locked_settles = preferred_locked_covered
                    && !overrides_match
                    && info_arc.workspace_versions.is_empty();
                let override_needs_history = !info_arc.versions_complete && overrides_match;
                let preferred_locked_needs_history = !info_arc.versions_complete
                    && preferred_locked_edge
                    && !preferred_locked_covered
                    && edge.range.exact_version().is_none();
                let prefer_lowest_needs_history = !info_arc.versions_complete
                    && prefer_lowest_edge
                    && !preferred_locked_settles
                    && edge.range.exact_version().is_none();
                let policy_needs_history = !info_arc.versions_complete
                    && !preferred_locked_settles
                    && edge.range.exact_version().is_none()
                    && (policy.time_cutoff_applies_to_package(&edge.canonical)
                        || policy.trust_policy_applies_to_package(&edge.canonical));
                let exact_missing_in_partial = !info_arc.versions_complete
                    && edge.range.exact_version_ref().is_some_and(|version| {
                        !info_arc.contains_version(version) && !info_arc.is_version_refused(version)
                    });
                let partial_already_covered = !info_arc.versions_complete
                    && info_arc.covered_ranges.contains(edge.range.raw());
                let preferred_covers_range = !overrides_match
                    && !preferred_locked_edge
                    && !prefer_lowest_edge
                    && exact_metadata_fast_path_eligible(
                        &client,
                        &route_table,
                        &edge.canonical,
                        &policy,
                    )
                    && info_arc.preferred_latest_satisfies(&edge.range);
                let local_override_satisfied = (edge.behavior.from_local_override
                    || (!state.local_override_alias_edges.is_empty()
                        && state
                            .local_override_alias_edges
                            .contains(&(edge.parent, edge.local_name.clone()))))
                    && edge
                        .range
                        .exact_version_ref()
                        .is_some_and(|version| info_arc.has_local_override_version(version));
                if !local_override_satisfied
                    && ((info_arc.needs_metadata_for_range(&edge.range)
                        && !preferred_covers_range
                        && !preferred_locked_settles)
                        || override_needs_history
                        || preferred_locked_needs_history
                        || prefer_lowest_needs_history
                        || policy_needs_history)
                {
                    let canonical = edge.canonical.clone();
                    let exact_version = edge
                        .range
                        .exact_version()
                        .filter(|_| !override_needs_history)
                        .map(|version| version.to_string());
                    let request = MetadataFetchKey::for_request(
                        canonical.clone(),
                        exact_version.clone(),
                        &client,
                        &route_table,
                        &policy,
                    );
                    let request = ordered_metadata.coalesce_request(request);
                    let new_fetch = ordered_metadata.start_request(&request)?;
                    if new_fetch && trace_metadata_fetches {
                        state.work_stats.record_metadata_edge_miss(
                            &edge.range,
                            reads_public_npm(&client, &route_table, &canonical),
                        );
                        if let Some(counted_metadata_edge_misses) =
                            counted_metadata_edge_misses.as_mut()
                        {
                            counted_metadata_edge_misses.insert(request.clone());
                        }
                    }
                    // If this partial cache entry came from an exact-version
                    // fetch (so `preferred_latest` is still `None`), allow the
                    // range miss to consult the preferred-latest cache/endpoint
                    // instead of unconditionally downloading the entire
                    // multi-megabyte full packument history. Once `preferred_latest`
                    // is already populated and didn't satisfy the range, we
                    // escalate one-way to full history (`preferred_range = None`).
                    let partial_miss_preferred_range = (exact_version.is_none()
                        && info_arc.preferred_latest.is_none()
                        && info_arc.workspace_versions.is_empty()
                        && !info_arc.has_refused_exact_versions()
                        && !preferred_range_attempted.contains(&canonical)
                        && !overrides_match
                        && !preferred_locked_edge
                        && !prefer_lowest_edge
                        && exact_metadata_fast_path_eligible(
                            &client,
                            &route_table,
                            &canonical,
                            &policy,
                        )
                        && edge.range.dist_tag().is_none_or(|tag| tag == "latest"))
                    .then(|| edge.range.clone());
                    if new_fetch && partial_miss_preferred_range.is_some() {
                        preferred_range_attempted.insert(canonical.clone());
                    }
                    let targeted_local_range = (exact_version.is_none()
                        && info_arc.workspace_versions.is_empty()
                        && !info_arc.has_refused_exact_versions()
                        && !overrides_match
                        && !preferred_locked_edge
                        && !prefer_lowest_edge
                        && !policy_needs_history
                        && edge.range.dist_tag().is_none()
                        && !edge.range.is_fallback()
                        && exact_metadata_fast_path_eligible(
                            &client,
                            &route_table,
                            &canonical,
                            &policy,
                        ))
                    .then(|| edge.range.clone());
                    let defer_foreign_optional = super::edge::edge_is_optional_in_context(
                        &edge, &state,
                    ) && matches!(&canonical, CanonicalKey::Npm { name } if is_likely_foreign_platform_package(name));
                    let slot = parked.entry(request.clone()).or_default();
                    slot.push(edge);
                    parked_max_depth = parked_max_depth.max(slot.len() as u32);
                    let worker_name = match &canonical {
                        CanonicalKey::Npm { name }
                            if range_aware_worker_batch
                                && !override_needs_history
                                && !preferred_locked_needs_history
                                && !prefer_lowest_needs_history
                                && !policy_needs_history
                                && !exact_missing_in_partial
                                && !partial_already_covered
                                && !info_arc.has_refused_exact_versions()
                                && !worker_batch_disabled.load(Ordering::Relaxed)
                                && matches!(
                                    route_table.route_for_package(name),
                                    UpstreamRoute::LpmWorker
                                ) =>
                        {
                            Some(name.clone())
                        }
                        _ => None,
                    };
                    if let Some(worker_name) = worker_name {
                        if worker_batch_stream.is_some() {
                            worker_stream_waiting.insert(canonical);
                        } else if new_fetch {
                            worker_batch_candidates.push((canonical, worker_name));
                        }
                    } else if new_fetch {
                        let local_probe_query = if let CanonicalKey::Npm { name } = &canonical
                            && !cache_dir_empty_or_missing
                            && !metadata_dispatch.replayed_failures.contains_key(&request)
                            && !metadata_jobs.has_prefetch_for(&canonical)
                            && !policy.release_times_needed_for_package(&canonical)
                            && !policy.trust_policy_applies_to_package(&canonical)
                            && client
                                .public_npm_access(&route_table.route_for_package(name))
                                .is_some()
                        {
                            if let Some(ref version) = exact_version {
                                NpmVersion::parse(version).ok().map(|parsed| {
                                    (
                                        name.clone(),
                                        crate::provider::ProjectionQuery::Exact { version: parsed },
                                        false,
                                        None,
                                    )
                                })
                            } else if let Some(range) = targeted_local_range {
                                // Try a targeted sparse range read against the fresh
                                // local `.projection` and merge its matched version(s)
                                // into the partial entry before escalating to full history.
                                Some((
                                    name.clone(),
                                    crate::provider::ProjectionQuery::Range {
                                        range: range.clone(),
                                        prefer_lowest: false,
                                    },
                                    false,
                                    Some(range),
                                ))
                            } else {
                                Some((
                                    name.clone(),
                                    crate::provider::ProjectionQuery::Full,
                                    false,
                                    None,
                                ))
                            }
                        } else {
                            None
                        };
                        if let Some((package_name, query, try_preferred, required_range)) =
                            local_probe_query
                        {
                            local_wave_probes.push(LocalWaveProbeCandidate {
                                request,
                                canonical,
                                package_name,
                                exact_version,
                                exact_is_preferred_only: false,
                                include_speculation: spec_tx.is_some(),
                                preferred_range: partial_miss_preferred_range,
                                defer_foreign_optional,
                                seed_range: None,
                                seed_is_direct: false,
                                query,
                                try_preferred,
                                required_range,
                            });
                        } else {
                            metadata_jobs.enqueue_with_options(
                                &metadata_dispatch,
                                canonical,
                                exact_version,
                                false,
                                spec_tx.is_some(),
                                partial_miss_preferred_range,
                                defer_foreign_optional,
                            );
                            dispatcher_rpc_count += 1;
                        }
                    }
                    continue;
                }
                let exact_refused = !overrides_match
                    && edge
                        .range
                        .exact_version_ref()
                        .is_some_and(|version| info_arc.is_version_refused(version));
                let needs_platform = if exact_refused || info_arc.platform_metadata_complete {
                    false
                } else {
                    match edge.range.exact_version_ref() {
                        Some(version) => {
                            info_arc.needs_platform_metadata_for_version(&version.to_string())
                        }
                        None => info_arc.needs_platform_metadata(),
                    }
                };
                let needs_supplemental = !exact_refused
                    && (info_arc.needs_trust_metadata_for_version(
                        &edge.canonical,
                        edge.range.exact_version_ref(),
                        &policy,
                    ) || info_arc.needs_release_time_metadata(&edge.canonical, &policy)
                        || needs_platform);
                if needs_supplemental && matches!(&edge.canonical, CanonicalKey::Npm { .. }) {
                    let edge_exact_version = edge.range.exact_version_ref().map(|v| v.to_string());
                    let request = MetadataFetchKey {
                        canonical: edge.canonical.clone(),
                        exact_version: edge_exact_version,
                    };
                    let request = ordered_metadata.coalesce_request(request);
                    let new_fetch = ordered_metadata.start_request(&request)?;
                    let slot = parked.entry(request.clone()).or_default();
                    slot.push(edge);
                    parked_max_depth = parked_max_depth.max(slot.len() as u32);
                    if new_fetch {
                        let attempts = hydration_attempts.entry(request.clone()).or_insert(0);
                        *attempts += 1;
                        if *attempts > MAX_HYDRATION_ATTEMPTS
                            || replayed_exhausted_hydrations.contains(&request)
                        {
                            memory.exhausted_hydrations.insert(request.clone());
                            return Err(registry_fetch_error(
                                &request.canonical,
                                lpm_common::LpmError::Registry(format!(
                                    "the registry's metadata for {} still lacks the release times or trust records the install policy needs after reading it {MAX_HYDRATION_ATTEMPTS} times",
                                    request.canonical
                                )),
                            ));
                        }
                        metadata_jobs.enqueue_hydration(
                            &metadata_dispatch,
                            request,
                            info_arc,
                            spec_tx.is_some(),
                        );
                    }
                    continue;
                }
                if !ordered_metadata.has_committed(&edge.canonical) {
                    let canonical = edge.canonical.clone();
                    let request = MetadataFetchKey::packument(canonical.clone());
                    let new_completion = ordered_metadata.start_request(&request)?;
                    let slot = parked.entry(request.clone()).or_default();
                    slot.push(edge);
                    parked_max_depth = parked_max_depth.max(slot.len() as u32);
                    if new_completion {
                        ordered_metadata.queue_cached_tracked(
                            canonical.clone(),
                            Ok(FetchedMetadata {
                                speculation: None,
                                latest_version: info_arc.latest_version.clone(),
                                info: Arc::clone(&info_arc),
                                shared_fact: None,
                                refused_exact_version: None,
                            }),
                        )?;
                        let mut completion = MetadataFetchCompletion {
                            shared_cache: &shared_cache,
                            shared_fact_cache: shared_fact_cache.as_ref(),
                            route_table: &route_table,
                            client: &client,
                            counted_metadata_edge_misses: counted_metadata_edge_misses.as_mut(),
                            trace_metadata_fetches,
                            spec_tx: spec_tx.as_ref(),
                            tarball_dispatched_count: &mut tarball_dispatched_count,
                            parked: &mut parked,
                            state: &mut state,
                            pending_root_constraints: &mut pending_root_constraints,
                        };
                        ordered_metadata.commit_ready(&mut completion)?;
                        if ordered_metadata.is_blocked_behind_earlier(&request)
                            && let Some(edges) = parked.get(&request)
                        {
                            prefetch_children_of_blocked_manifest(
                                edges,
                                &canonical,
                                &info_arc,
                                &state.overrides,
                                &policy,
                                &extension_overlay,
                                &shared_cache,
                                shared_fact_cache.as_ref(),
                                &ordered_metadata,
                                &mut metadata_jobs,
                                &metadata_dispatch,
                                spec_tx.is_some(),
                            );
                        }
                    }
                    continue;
                }
                let info_arc = match super::manifest::refresh_missing_range(
                    &edge,
                    info_arc,
                    &state,
                    &client,
                    &route_table,
                    &shared_cache,
                    &policy,
                    &mut memory.refreshes,
                )
                .await
                {
                    Ok(info) => info,
                    Err(error) => {
                        super::manifest::propagate_fetch_error(&edge, &error, &mut state)?;
                        pending_root_constraints.complete_root_edge(&edge, &mut state.task_queue);
                        continue;
                    }
                };
                let info_arc = extension_overlay.apply(&edge.canonical, info_arc);
                let preferred = if !exact_refused
                    && (policy.release_age_checks_all_packages() || policy.requires_trust_history())
                {
                    let tree_policy_started = trace_metadata_fetches.then(Instant::now);
                    let prefer_lowest = super::edge::edge_prefers_lowest(&edge, &state);
                    let preferred = preferred_tree_compatible_version_for_edge(
                        &edge,
                        &info_arc,
                        &policy,
                        &tree_provider,
                        &mut tree_status_cache,
                        prefer_lowest,
                    )
                    .await;
                    if let Some(started) = tree_policy_started {
                        tree_policy_ns =
                            tree_policy_ns.saturating_add(duration_ns(started.elapsed()));
                    }
                    preferred
                } else {
                    None
                };
                process_edge_with_preferred(&edge, &info_arc, preferred, &mut state)?;
                state.flush_selected_packages().await;
                pending_root_constraints.complete_root_edge(&edge, &mut state.task_queue);
                continue;
            }
            // Cache miss — park the edge and dispatch one fetch per
            // canonical. Worker-routed npm misses discovered in this
            // drain are grouped into one batch below; direct/custom
            // routes keep the existing per-package fetch path.
            let canonical = edge.canonical.clone();
            let overrides_match = !state.overrides.is_empty()
                && state
                    .overrides
                    .may_match_package(canonical.as_canonical_cow().as_ref());
            let is_direct_edge = super::edge::is_direct_manifest_edge(&edge, &state);
            let prefer_lowest_edge =
                super::edge::edge_prefers_lowest(&edge, &state) && edge.range.dist_tag().is_none();
            let direct_pin_candidate = is_direct_edge
                .then(|| policy.direct_pin_for(&edge.local_name))
                .flatten()
                .filter(|version| {
                    if super::version::is_pure_dist_tag(&edge.range) {
                        policy.enforces_locked_versions()
                    } else {
                        edge.range.satisfies(version)
                    }
                });
            let edge_pin_candidate = (!is_direct_edge && edge.parent != 0)
                .then(|| {
                    let parent_node = &state.nodes[edge.parent as usize];
                    let allow_transitive_tag = super::version::is_pure_dist_tag(&edge.range)
                        && policy.allows_transitive_tag_pin(
                            &parent_node.canonical,
                            &parent_node.version,
                            &edge.local_name,
                        );
                    (edge.range.dist_tag().is_none() || allow_transitive_tag).then(|| {
                        policy.edge_pins_for_edge(
                            &parent_node.canonical,
                            &parent_node.version,
                            &edge.local_name,
                            state.edge_canonical_hops_for(&edge),
                            &edge.canonical,
                        )
                    })?
                })
                .flatten()
                .and_then(|list| {
                    list.iter().find(|v| {
                        super::version::transitive_pin_matches_raw(&edge.range, v, &policy)
                    })
                });
            let preferred_locked_edge = policy.has_preferred_versions()
                && (direct_pin_candidate.is_some()
                    || edge_pin_candidate.is_some()
                    || (edge.range.dist_tag().is_none()
                        && policy.preferred_versions_for(&canonical).is_some()));
            let preferred_locked_exact = (!overrides_match
                && preferred_locked_edge
                && edge.range.exact_version().is_none()
                && exact_metadata_fast_path_eligible(&client, &route_table, &canonical, &policy)
                && !matches!(
                    &canonical,
                    CanonicalKey::Npm { name }
                        if matches!(
                            route_table.route_for_package(name),
                            UpstreamRoute::LpmWorker
                        )
                ))
            .then(|| {
                direct_pin_candidate
                    .or(edge_pin_candidate)
                    .map(ToString::to_string)
                    .or_else(|| {
                        if edge.range.dist_tag().is_some() {
                            return None;
                        }
                        policy
                            .preferred_versions_for(&canonical)
                            .and_then(|preferred| {
                                let picked = if prefer_lowest_edge {
                                    preferred.iter().rev().find(|v| edge.range.satisfies(v))
                                } else {
                                    preferred.iter().find(|v| edge.range.satisfies(v))
                                };
                                picked.map(ToString::to_string)
                            })
                    })
            })
            .flatten();
            let exact_is_preferred_only = preferred_locked_exact.is_some();
            let exact_version = edge
                .range
                .exact_version()
                .filter(|_| !overrides_match)
                .map(|version| version.to_string())
                .or(preferred_locked_exact);
            let request = MetadataFetchKey::for_request(
                canonical.clone(),
                exact_version.clone(),
                &client,
                &route_table,
                &policy,
            );
            let request = ordered_metadata.coalesce_request(request);
            let new_fetch = ordered_metadata.start_request(&request)?;
            if new_fetch && trace_metadata_fetches {
                state.work_stats.record_metadata_edge_miss(
                    &edge.range,
                    reads_public_npm(&client, &route_table, &canonical),
                );
                if let Some(counted_metadata_edge_misses) = counted_metadata_edge_misses.as_mut() {
                    counted_metadata_edge_misses.insert(request.clone());
                }
            }
            let preferred_range = (exact_version.is_none()
                && !overrides_match
                && !preferred_locked_edge
                && !prefer_lowest_edge
                && exact_metadata_fast_path_eligible(&client, &route_table, &canonical, &policy)
                && edge.range.dist_tag().is_none_or(|tag| tag == "latest"))
            .then(|| edge.range.clone());
            if new_fetch && preferred_range.is_some() {
                preferred_range_attempted.insert(canonical.clone());
            }
            let seed_range = new_fetch.then(|| edge.range.clone());
            let seed_is_direct = prefer_lowest_edge;
            let defer_foreign_optional = super::edge::edge_is_optional_in_context(&edge, &state)
                && matches!(&canonical, CanonicalKey::Npm { name } if is_likely_foreign_platform_package(name));
            let slot = parked.entry(request.clone()).or_default();
            slot.push(edge);
            parked_max_depth = parked_max_depth.max(slot.len() as u32);
            if new_fetch {
                let include_speculation = spec_tx.is_some();
                let worker_name = match &canonical {
                    CanonicalKey::Npm { name }
                        if !(range_aware_worker_batch
                            && prefer_lowest_edge
                            && exact_version.is_none())
                            && !worker_batch_disabled.load(Ordering::Relaxed)
                            && matches!(
                                route_table.route_for_package(name),
                                UpstreamRoute::LpmWorker
                            )
                            && !(prefer_offline && client.is_metadata_fresh(name)) =>
                    {
                        Some(name.clone())
                    }
                    _ => None,
                };
                if let Some(name) = worker_name {
                    if worker_batch_stream.is_some() {
                        worker_stream_waiting.insert(canonical);
                    } else {
                        worker_batch_candidates.push((canonical, name));
                    }
                } else {
                    let local_probe_query = if let CanonicalKey::Npm { name } = &canonical
                        && !cache_dir_empty_or_missing
                        && !metadata_dispatch.replayed_failures.contains_key(&request)
                        && !metadata_jobs.has_prefetch_for(&canonical)
                        && !policy.release_times_needed_for_package(&canonical)
                        && !policy.trust_policy_applies_to_package(&canonical)
                        && client
                            .public_npm_access(&route_table.route_for_package(name))
                            .is_some()
                    {
                        if let Some(ref version) = exact_version {
                            NpmVersion::parse(version).ok().map(|parsed| {
                                (
                                    name.clone(),
                                    crate::provider::ProjectionQuery::Exact { version: parsed },
                                    false,
                                    None,
                                )
                            })
                        } else if let Some(ref range) = preferred_range
                            && range.dist_tag().is_none()
                            && !range.is_fallback()
                            && !policy.has_preferred_versions()
                        {
                            Some((
                                name.clone(),
                                crate::provider::ProjectionQuery::Range {
                                    range: range.clone(),
                                    prefer_lowest: false,
                                },
                                true,
                                Some(range.clone()),
                            ))
                        } else {
                            Some((
                                name.clone(),
                                crate::provider::ProjectionQuery::Full,
                                false,
                                None,
                            ))
                        }
                    } else {
                        None
                    };
                    if let Some((package_name, query, try_preferred, required_range)) =
                        local_probe_query
                    {
                        local_wave_probes.push(LocalWaveProbeCandidate {
                            request,
                            canonical,
                            package_name,
                            exact_version,
                            exact_is_preferred_only,
                            include_speculation,
                            preferred_range,
                            defer_foreign_optional,
                            seed_range,
                            seed_is_direct,
                            query,
                            try_preferred,
                            required_range,
                        });
                    } else {
                        if let Some(seed_range) = &seed_range {
                            metadata_jobs.seed_stale_closure(
                                &metadata_dispatch,
                                &canonical,
                                seed_range,
                                seed_is_direct,
                                include_speculation,
                                &state.overrides,
                            );
                        }
                        metadata_jobs.enqueue_with_options(
                            &metadata_dispatch,
                            canonical,
                            exact_version,
                            exact_is_preferred_only,
                            include_speculation,
                            preferred_range,
                            defer_foreign_optional,
                        );
                        dispatcher_rpc_count += 1;
                    }
                }
            }
        }

        if let Some(started) = edge_drain_started {
            edge_drain_ns = edge_drain_ns.saturating_add(duration_ns(started.elapsed()));
        }

        // Wave-batched warm local `.projection` probe: checks fresh local disk
        // projections in coarse blocking chunks without acquiring HTTP permits
        // or spawning per-package tasks. Genuine misses fall through cleanly to
        // `metadata_jobs` with stale-cache seeding intact.
        if !local_wave_probes.is_empty() {
            let probe_started = trace_metadata_fetches.then(Instant::now);
            let probe_routes: Vec<_> = local_wave_probes
                .iter()
                .map(|candidate| route_table.route_for_package(&candidate.package_name))
                .collect();
            let probe_requests = local_wave_probes
                .iter()
                .zip(probe_routes.iter())
                .map(|(candidate, route)| {
                    let access = client
                        .public_npm_access(route)
                        .expect("local wave probe candidate verified public npm access");
                    let (preferred_range_raw, preferred_accepts_latest) = if candidate.try_preferred
                    {
                        if let Some(ref range) = candidate.required_range {
                            let candidate_range = range.clone();
                            let range_allows_prerelease = candidate_range.raw().contains('-')
                                || candidate_range.is_fallback()
                                || candidate_range
                                    .exact_version_ref()
                                    .is_some_and(NpmVersion::is_prerelease);
                            (
                                range.dist_tag().is_none().then(|| range.raw().to_owned()),
                                Some(Box::new(move |version: &str| {
                                    if !range_allows_prerelease
                                        && version
                                            .split_once('+')
                                            .map_or(version, |(core, _)| core)
                                            .contains('-')
                                    {
                                        return false;
                                    }
                                    NpmVersion::parse(version)
                                        .is_ok_and(|parsed| candidate_range.satisfies(&parsed))
                                })
                                    as Box<dyn Fn(&str) -> bool + Send>),
                            )
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    };
                    lpm_registry::LocalProjectionProbeRequest {
                        name: candidate.package_name.clone(),
                        access,
                        exact_version: candidate.exact_version.clone(),
                        try_preferred: candidate.try_preferred,
                        preferred_range_raw,
                        preferred_accepts_latest,
                        query: candidate.query.clone(),
                    }
                })
                .collect();
            let probe_results = client
                .probe_local_projections_batch::<crate::provider::ManifestProjection>(
                    probe_requests,
                )
                .await;
            let probe_elapsed_ms = probe_started.map_or(0, |s| s.elapsed().as_millis());
            let mut any_local_hit = false;
            for (candidate, hit) in local_wave_probes.into_iter().zip(probe_results) {
                let accepted = hit.and_then(|(projection, is_partial, from_exact_doc)| {
                    let crate::provider::ManifestProjection {
                        mut info,
                        dist_tags,
                        version_count,
                    } = projection;
                    if let Some(ref version) = candidate.exact_version {
                        if info.version_view(version).is_none()
                            || info.needs_platform_metadata_for_version(version)
                        {
                            return None;
                        }
                        if !(info.versions_complete
                            || is_partial
                            || (info.tarball_url(version).is_some()
                                && info.integrity(version).is_some()))
                        {
                            return None;
                        }
                    } else {
                        if info.needs_platform_metadata() {
                            return None;
                        }
                        if let Some(ref range) = candidate.required_range {
                            if !info.versions_complete {
                                let range_allows_prerelease = range.raw().contains('-')
                                    || range.is_fallback()
                                    || range
                                        .exact_version_ref()
                                        .is_some_and(NpmVersion::is_prerelease);
                                let latest_satisfies =
                                    info.latest_version.as_ref().is_some_and(|latest| {
                                        info.contains_version(latest)
                                            && !info.is_version_deprecated(latest)
                                            && !info.is_version_refused(latest)
                                            && (range_allows_prerelease || !latest.is_prerelease())
                                            && range.satisfies(latest)
                                    });
                                let matches_range = is_partial
                                    || info.covered_ranges.contains(range.raw())
                                    || latest_satisfies;
                                if !matches_range {
                                    return None;
                                }
                                if info.latest_version.as_ref().is_some_and(|latest| {
                                    info.contains_version(latest)
                                        && !info.is_version_deprecated(latest)
                                }) {
                                    info.preferred_latest = info.latest_version.clone();
                                }
                            }
                        } else if !info.versions_complete {
                            return None;
                        }
                    }
                    Some((info, dist_tags, version_count, from_exact_doc))
                });
                if let Some((info, dist_tags, version_count, from_exact_doc)) = accepted {
                    let latest_version = info.latest_version.clone();
                    let info = Arc::new(info);
                    let mut fetched = fetched_metadata_from_arc(
                        latest_version,
                        dist_tags,
                        info,
                        candidate.include_speculation,
                    );
                    fetched.shared_fact = Some(Arc::clone(&fetched.info));
                    if trace_metadata_fetches {
                        lpm_registry::timing::record_metadata_fetch_detail(
                            lpm_registry::timing::MetadataFetchDetailRecord {
                                package: candidate.package_name,
                                route: if from_exact_doc || candidate.exact_version.is_some() {
                                    "npm_direct_version_doc"
                                } else {
                                    "npm_direct"
                                },
                                total_ms: probe_elapsed_ms,
                                cache_read_ms: probe_elapsed_ms,
                                version_count,
                                cache_hit: true,
                                projection_hit: true,
                                ..Default::default()
                            },
                        );
                    }
                    ordered_metadata.queue_tracked(candidate.request, Ok(fetched))?;
                    any_local_hit = true;
                } else {
                    if let Some(seed_range) = &candidate.seed_range {
                        metadata_jobs.seed_stale_closure(
                            &metadata_dispatch,
                            &candidate.canonical,
                            seed_range,
                            candidate.seed_is_direct,
                            candidate.include_speculation,
                            &state.overrides,
                        );
                    }
                    metadata_jobs.enqueue_with_options(
                        &metadata_dispatch,
                        candidate.canonical,
                        candidate.exact_version,
                        candidate.exact_is_preferred_only,
                        candidate.include_speculation,
                        candidate.preferred_range,
                        candidate.defer_foreign_optional,
                    );
                    dispatcher_rpc_count += 1;
                }
            }
            if any_local_hit {
                let mut completion = MetadataFetchCompletion {
                    shared_cache: &shared_cache,
                    shared_fact_cache: shared_fact_cache.as_ref(),
                    route_table: &route_table,
                    client: &client,
                    counted_metadata_edge_misses: counted_metadata_edge_misses.as_mut(),
                    trace_metadata_fetches,
                    spec_tx: spec_tx.as_ref(),
                    tarball_dispatched_count: &mut tarball_dispatched_count,
                    parked: &mut parked,
                    state: &mut state,
                    pending_root_constraints: &mut pending_root_constraints,
                };
                ordered_metadata.commit_ready(&mut completion)?;
                if worker_batch_candidates.is_empty() && !state.task_queue.is_empty() {
                    continue;
                }
            }
        }

        if !worker_batch_candidates.is_empty() {
            let worker_names: Vec<String> = worker_batch_candidates
                .iter()
                .map(|(_, name)| name.clone())
                .collect();
            let worker_package_specs = if range_aware_worker_batch {
                let mut specs =
                    worker_package_specs_from_parked_edges(&worker_batch_candidates, &parked);
                adjust_worker_specs_for_preferred_versions(&mut specs, &policy);
                specs
            } else {
                Vec::new()
            };
            record_pending_high_water(&mut pending_high_water, ordered_metadata.len());
            if streaming_worker_batch && !worker_package_specs.is_empty() {
                match client
                    .batch_metadata_deep_with_release_age_packages_and_package_specs_stream(
                        &worker_names,
                        &release_age_package_names,
                        release_age_all_packages,
                        &worker_package_specs,
                        release_age_cutoff_unix,
                    )
                    .await
                {
                    Ok(stream) => {
                        dispatcher_rpc_count += 1;
                        worker_batch_stream = Some(stream);
                        worker_batch_stream_package_specs = worker_package_specs.clone();
                        worker_stream_can_batch_waiting = false;
                        worker_stream_waiting.extend(
                            worker_batch_candidates
                                .into_iter()
                                .map(|(canonical, _)| canonical),
                        );
                        continue;
                    }
                    Err(e) => {
                        worker_batch_disabled.store(true, Ordering::Relaxed);
                        tracing::debug!(
                            "greedy-fusion: streaming Worker tail batch failed to open ({} names): {e} \
                             — falling back to per-package dispatch",
                            worker_batch_candidates.len()
                        );
                        for (canonical, _) in worker_batch_candidates {
                            spawn_metadata_fetch_job(
                                &mut metadata_jobs,
                                &metadata_dispatch,
                                canonical,
                                None,
                                spec_tx.is_some(),
                            );
                            dispatcher_rpc_count += 1;
                        }
                    }
                }
            } else {
                let batch_result = if worker_package_specs.is_empty() {
                    client
                        .batch_metadata_deep_with_release_age_packages(
                            &worker_names,
                            &release_age_package_names,
                            release_age_all_packages,
                        )
                        .await
                } else {
                    client
                        .batch_metadata_deep_with_release_age_packages_and_package_specs(
                            &worker_names,
                            &release_age_package_names,
                            release_age_all_packages,
                            &worker_package_specs,
                            release_age_cutoff_unix,
                        )
                        .await
                };
                match batch_result {
                    Ok(batch) => {
                        dispatcher_rpc_count += 1;
                        let mut returned = AHashSet::with_capacity(batch.len());
                        let mut batch_package_specs = worker_package_specs.clone();
                        for meta in batch.values() {
                            extend_covered_ranges_from_metadata(&mut batch_package_specs, meta);
                        }
                        let mut batch_entries: Vec<_> = batch.into_iter().collect();
                        batch_entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
                        for (name, meta) in batch_entries {
                            let canonical = crate::package::CanonicalKey::from_dep_name(&name);
                            if matches!(canonical, crate::package::CanonicalKey::Root) {
                                continue;
                            }
                            if !matches!(
                                route_table.route_for_package(&name),
                                UpstreamRoute::LpmWorker
                            ) {
                                continue;
                            }
                            returned.insert(canonical.clone());
                            let fetched = if worker_package_specs.is_empty() {
                                parse_fetched_metadata(
                                    meta,
                                    spec_tx.is_some(),
                                    trace_metadata_fetches,
                                )
                            } else {
                                parse_partial_fetched_metadata(
                                    meta,
                                    spec_tx.is_some(),
                                    trace_metadata_fetches,
                                    covered_ranges_for_name(&batch_package_specs, &name),
                                )
                            };
                            if let Some(result) =
                                ordered_metadata.queue_if_tracked(canonical.clone(), Ok(fetched))?
                            {
                                let mut completion = MetadataFetchCompletion {
                                    shared_cache: &shared_cache,
                                    shared_fact_cache: shared_fact_cache.as_ref(),
                                    route_table: &route_table,
                                    client: &client,
                                    counted_metadata_edge_misses: counted_metadata_edge_misses
                                        .as_mut(),
                                    trace_metadata_fetches,
                                    spec_tx: spec_tx.as_ref(),
                                    tarball_dispatched_count: &mut tarball_dispatched_count,
                                    parked: &mut parked,
                                    state: &mut state,
                                    pending_root_constraints: &mut pending_root_constraints,
                                };
                                complete_metadata_fetch(
                                    MetadataFetchKey::packument(canonical),
                                    result,
                                    &mut completion,
                                )?;
                            }
                        }

                        for (canonical, _) in worker_batch_candidates {
                            if returned.contains(&canonical) {
                                continue;
                            }
                            spawn_metadata_fetch_job(
                                &mut metadata_jobs,
                                &metadata_dispatch,
                                canonical,
                                None,
                                spec_tx.is_some(),
                            );
                            dispatcher_rpc_count += 1;
                        }
                        let mut completion = MetadataFetchCompletion {
                            shared_cache: &shared_cache,
                            shared_fact_cache: shared_fact_cache.as_ref(),
                            route_table: &route_table,
                            client: &client,
                            counted_metadata_edge_misses: counted_metadata_edge_misses.as_mut(),
                            trace_metadata_fetches,
                            spec_tx: spec_tx.as_ref(),
                            tarball_dispatched_count: &mut tarball_dispatched_count,
                            parked: &mut parked,
                            state: &mut state,
                            pending_root_constraints: &mut pending_root_constraints,
                        };
                        ordered_metadata.commit_ready(&mut completion)?;
                        continue;
                    }
                    Err(e) => {
                        worker_batch_disabled.store(true, Ordering::Relaxed);
                        tracing::debug!(
                            "greedy-fusion: Worker tail batch failed ({} names): {e} \
                             — falling back to per-package dispatch",
                            worker_batch_candidates.len()
                        );
                        for (canonical, _) in worker_batch_candidates {
                            spawn_metadata_fetch_job(
                                &mut metadata_jobs,
                                &metadata_dispatch,
                                canonical,
                                None,
                                spec_tx.is_some(),
                            );
                            dispatcher_rpc_count += 1;
                        }
                    }
                }
            }
        }

        // ── Speculative peer-manifest prefetch ───────────────────
        //
        // For every peer requirement collected during the just-drained
        // batch of regular dep edges, dispatch a metadata fetch
        // CONCURRENT with the rest of the dispatch. By the time the
        // main loop terminates and the peer-drain pass runs, the
        // manifest is already in `shared_cache` — the drain becomes a
        // pure classify-and-synthesize pass with zero serial network
        // round-trips on the critical path.
        //
        // Without this, the drain helper's fetch closure ran a serial
        // `fetch_metadata_raw` per missing peer canonical AFTER the
        // main loop had already terminated. For typical projects with
        // 0–3 unmet peers this added ~50–300 ms of pure-network
        // latency. Overlapping that with the regular dep dispatch
        // eliminates the serial tail.
        //
        // Idempotency: `pick_peer_prefetch_candidates` filters out
        // canonicals that are already cached or already in flight, so
        // re-running this block in the next iteration won't double-
        // dispatch. The dispatcher's `inflight.insert` guard would
        // catch any miss but is redundant here.
        if auto_install_peers {
            let candidates = pick_peer_prefetch_candidates_from(
                &state,
                &shared_cache,
                ordered_metadata.inflight(),
                peer_prefetch_cursor,
            );
            peer_prefetch_cursor = state.peer_requirements.len();
            for canonical in candidates {
                // Mirror the cache-miss spawn path — same metadata
                // semaphore, same is_npm derivation, same tarball-spec
                // forward when the manifest lands. `parked.remove()`
                // returns None for these (nothing was parked) so the
                // resume step is a no-op.
                if !ordered_metadata.start(&canonical)? {
                    continue;
                }
                let include_speculation = spec_tx.is_some();
                spawn_metadata_fetch_job(
                    &mut metadata_jobs,
                    &metadata_dispatch,
                    canonical,
                    None,
                    include_speculation,
                );
                dispatcher_rpc_count += 1;
                peer_prefetch_count += 1;
            }
        }

        record_pending_high_water(&mut pending_high_water, ordered_metadata.len());

        // ── Termination invariant + peer-drain hook ──────────────
        // Both queues empty + zero in-flight metadata jobs ⇒ no
        // future edges can appear from the regular dep walk. Before
        // declaring victory, run ONE peer-drain pass: it may
        // synthesize ambient root-scoped install edges for unmet
        // peers, which re-arms the loop. The pass is a no-op when
        // `peer_requirements` is empty OR `auto_install_peers`
        // is false.
        if metadata_jobs.is_empty() && state.task_queue.is_empty() {
            let mut worker_stream_finished = false;
            if let Some(stream) = worker_batch_stream.as_mut() {
                match stream.next().await {
                    Ok(Some((name, meta))) => {
                        let canonical = crate::package::CanonicalKey::from_dep_name(&name);
                        if !matches!(canonical, crate::package::CanonicalKey::Root)
                            && matches!(
                                route_table.route_for_package(&name),
                                UpstreamRoute::LpmWorker
                            )
                        {
                            worker_stream_waiting.remove(&canonical);
                            let covered_ranges =
                                covered_ranges_for_name(&worker_batch_stream_package_specs, &name);
                            extend_covered_ranges_from_metadata(
                                &mut worker_batch_stream_package_specs,
                                &meta,
                            );
                            let fetched = parse_partial_fetched_metadata(
                                meta,
                                spec_tx.is_some(),
                                trace_metadata_fetches,
                                covered_ranges,
                            );
                            if let Some(result) =
                                ordered_metadata.queue_if_tracked(canonical.clone(), Ok(fetched))?
                            {
                                let mut completion = MetadataFetchCompletion {
                                    shared_cache: &shared_cache,
                                    shared_fact_cache: shared_fact_cache.as_ref(),
                                    route_table: &route_table,
                                    client: &client,
                                    counted_metadata_edge_misses: counted_metadata_edge_misses
                                        .as_mut(),
                                    trace_metadata_fetches,
                                    spec_tx: spec_tx.as_ref(),
                                    tarball_dispatched_count: &mut tarball_dispatched_count,
                                    parked: &mut parked,
                                    state: &mut state,
                                    pending_root_constraints: &mut pending_root_constraints,
                                };
                                complete_metadata_fetch(
                                    MetadataFetchKey::packument(canonical),
                                    result,
                                    &mut completion,
                                )?;
                            }
                            let mut completion = MetadataFetchCompletion {
                                shared_cache: &shared_cache,
                                shared_fact_cache: shared_fact_cache.as_ref(),
                                route_table: &route_table,
                                client: &client,
                                counted_metadata_edge_misses: counted_metadata_edge_misses.as_mut(),
                                trace_metadata_fetches,
                                spec_tx: spec_tx.as_ref(),
                                tarball_dispatched_count: &mut tarball_dispatched_count,
                                parked: &mut parked,
                                state: &mut state,
                                pending_root_constraints: &mut pending_root_constraints,
                            };
                            ordered_metadata.commit_ready(&mut completion)?;
                        }
                        continue;
                    }
                    Ok(None) => {
                        worker_stream_finished = true;
                    }
                    Err(e) => {
                        worker_stream_finished = true;
                        worker_batch_disabled.store(true, Ordering::Relaxed);
                        tracing::debug!(
                            "greedy-fusion: streaming Worker batch failed mid-body: {e} \
                             — falling back to per-package dispatch for pending names"
                        );
                    }
                }
            }

            if worker_stream_finished {
                worker_batch_stream = None;
                worker_batch_stream_package_specs.clear();
                if !worker_stream_waiting.is_empty() {
                    let waiting_candidates: Vec<(CanonicalKey, String)> = worker_stream_waiting
                        .iter()
                        .filter_map(|canonical| match canonical {
                            CanonicalKey::Npm { name } => Some((canonical.clone(), name.clone())),
                            CanonicalKey::Root | CanonicalKey::Lpm { .. } => None,
                        })
                        .collect();
                    if worker_stream_can_batch_waiting && !waiting_candidates.is_empty() {
                        let worker_names: Vec<String> = waiting_candidates
                            .iter()
                            .map(|(_, name)| name.clone())
                            .collect();
                        let mut worker_package_specs =
                            worker_package_specs_from_parked_edges(&waiting_candidates, &parked);
                        adjust_worker_specs_for_preferred_versions(
                            &mut worker_package_specs,
                            &policy,
                        );
                        if !worker_package_specs.is_empty() {
                            record_pending_high_water(
                                &mut pending_high_water,
                                ordered_metadata.len(),
                            );
                            match client
                                .batch_metadata_deep_with_release_age_packages_and_package_specs_stream(
                                    &worker_names,
                                    &release_age_package_names,
                                    release_age_all_packages,
                                    &worker_package_specs,
                                    release_age_cutoff_unix,
                                )
                                .await
                            {
                                Ok(stream) => {
                                    dispatcher_rpc_count += 1;
                                    worker_batch_stream = Some(stream);
                                    worker_batch_stream_package_specs = worker_package_specs;
                                    worker_stream_can_batch_waiting = false;
                                    continue;
                                }
                                Err(e) => {
                                    worker_batch_disabled.store(true, Ordering::Relaxed);
                                    tracing::debug!(
                                        "greedy-fusion: streaming Worker follow-up batch failed to open ({} names): {e} \
                                         — falling back to per-package dispatch",
                                        waiting_candidates.len()
                                    );
                                }
                            }
                        }
                    }

                    worker_stream_can_batch_waiting = false;
                    for canonical in worker_stream_waiting.drain() {
                        spawn_metadata_fetch_job(
                            &mut metadata_jobs,
                            &metadata_dispatch,
                            canonical,
                            None,
                            spec_tx.is_some(),
                        );
                        dispatcher_rpc_count += 1;
                    }
                    continue;
                }
                worker_stream_can_batch_waiting = false;
            }

            debug_assert!(
                parked.is_empty(),
                "greedy-fusion: non-empty parked at termination — invariant violated \
                 (parked_keys={:?})",
                parked.keys().collect::<Vec<_>>()
            );
            if !ordered_metadata.is_empty() {
                return Err(ResolveError::Internal(
                    "metadata completions are blocked without a pending source".into(),
                ));
            }
            if !pending_root_constraints.is_empty() {
                return Err(ResolveError::Internal(
                    "root constraints are blocked without pending metadata".into(),
                ));
            }

            if range_aware_worker_batch {
                dispatcher_rpc_count += hydrate_partial_worker_peer_cache(
                    &client,
                    &route_table,
                    &shared_cache,
                    &policy,
                    &state,
                    trace_metadata_fetches,
                )
                .await?;
            }

            // Pre-fetch missing peer manifests concurrently before the
            // deterministic classification loop so unmet peers finish in
            // one bounded round-trip instead of N serial requests while
            // preserving exact canonical-order error and fallback handling.
            type PrefetchedPeerMap =
                AHashMap<CanonicalKey, Result<Arc<CachedPackageInfo>, ResolveError>>;
            let prefetched_peer_results: Arc<parking_lot::Mutex<PrefetchedPeerMap>> =
                Arc::new(parking_lot::Mutex::new(AHashMap::new()));
            // A tag a workspace spec names picks a workspace version, so it
            // needs current tags as much as a peer range naming one.
            let workspace_names_a_tag = |canonical: &CanonicalKey| {
                state
                    .workspace_specs
                    .as_deref()
                    .and_then(|specs| specs.ranges(canonical))
                    .is_some_and(|ranges| ranges.iter().any(|range| range.dist_tag().is_some()))
            };
            let peers_named_by_tag: Arc<AHashSet<CanonicalKey>> = Arc::new(
                state
                    .peer_requirements
                    .iter()
                    .filter(|requirement| {
                        requirement.range.dist_tag().is_some()
                            || workspace_names_a_tag(&requirement.canonical)
                    })
                    .map(|requirement| requirement.canonical.clone())
                    .collect(),
            );
            let peer_required_ranges: Arc<AHashMap<CanonicalKey, Vec<NpmRange>>> =
                if prefer_offline || policy.enforces_locked_versions() {
                    let mut map: AHashMap<CanonicalKey, Vec<NpmRange>> = AHashMap::new();
                    for req in &state.peer_requirements {
                        if !req.optional {
                            map.entry(req.canonical.clone())
                                .or_default()
                                .push(req.range.clone());
                        }
                    }
                    Arc::new(map)
                } else {
                    Arc::new(AHashMap::new())
                };
            if !state.peer_requirements.is_empty() {
                let declared = declared_roots(&state);
                let mut missing_peer_canonicals: Vec<CanonicalKey> = Vec::new();
                let mut seen_peers: AHashSet<&CanonicalKey> = AHashSet::new();
                for req in &state.peer_requirements {
                    let needs_override = !state.overrides.is_empty()
                        && state
                            .overrides
                            .may_match_package(&req.canonical.to_string());
                    let needs_dist_tag = peers_named_by_tag.contains(&req.canonical);
                    let needs_install = auto_install_peers
                        && !req.optional
                        && !state.resolved.get(&req.canonical).is_some_and(|nodes| {
                            nodes
                                .iter()
                                .any(|(version, _)| req.range.satisfies(version))
                        })
                        && !root_provides_peer(&state, Some(&declared), req);
                    if !(needs_override || needs_dist_tag || needs_install) {
                        continue;
                    }
                    if !seen_peers.insert(&req.canonical) {
                        continue;
                    }
                    let already_ready = cached_manifest_from_importer_or_facts(
                        &shared_cache,
                        shared_fact_cache.as_ref(),
                        &req.canonical,
                    )
                    .is_some_and(|info| {
                        let missing_required = prefer_offline
                            && info.workspace_versions.is_empty()
                            && !revalidated_peers.lock().contains(&req.canonical)
                            && peer_required_ranges
                                .get(&req.canonical)
                                .is_some_and(|ranges| {
                                    ranges.iter().any(|range| {
                                        super::version::versions_by_npm_preference(&info, range)
                                            .next()
                                            .is_none()
                                    })
                                });
                        let missing_enforced_locked =
                            info.workspace_versions.is_empty()
                                && peer_required_ranges
                                    .get(&req.canonical)
                                    .is_some_and(|ranges| {
                                        ranges.iter().any(|range| {
                                            super::version::missing_enforced_locked_version(
                                                &req.canonical,
                                                &info,
                                                range,
                                                &policy,
                                            )
                                            .is_some_and(|ver| {
                                                !peer_exact_fallback_tried
                                                    .lock()
                                                    .contains(&(req.canonical.clone(), ver.clone()))
                                            })
                                        })
                                    });
                        info.versions_complete
                            && !info.needs_policy_metadata(&req.canonical, &policy)
                            && !info.needs_platform_metadata()
                            && !(needs_dist_tag && info.expired_within_release_age_window)
                            && !missing_required
                            && !missing_enforced_locked
                    });
                    if !already_ready {
                        missing_peer_canonicals.push(req.canonical.clone());
                    }
                }
                if missing_peer_canonicals.len() > 1 {
                    let concurrency = npm_fanout.clamp(1, 16);
                    let fetched_batch: Vec<(
                        CanonicalKey,
                        Result<Arc<CachedPackageInfo>, ResolveError>,
                    )> = futures::stream::iter(missing_peer_canonicals)
                        .map(|canonical| {
                            let client = client.clone();
                            let route_table = route_table.clone();
                            let shared_cache = shared_cache.clone();
                            let shared_fact_cache = shared_fact_cache.clone();
                            let policy = policy.clone();
                            let requirements_name_a_tag = peers_named_by_tag.contains(&canonical);
                            let peer_required_ranges = Arc::clone(&peer_required_ranges);
                            let revalidated_peers = Arc::clone(&revalidated_peers);
                            let peer_exact_fallback_tried = Arc::clone(&peer_exact_fallback_tried);
                            async move {
                                let res = if let Some(info_arc) =
                                    cached_manifest_from_importer_or_facts(
                                        &shared_cache,
                                        shared_fact_cache.as_ref(),
                                        &canonical,
                                    )
                                    && info_arc.versions_complete
                                {
                                    ensure_policy_metadata_for_cached_manifest(
                                        &canonical,
                                        info_arc,
                                        &client,
                                        &route_table,
                                        &shared_cache,
                                        &policy,
                                        trace_metadata_fetches,
                                    )
                                    .await
                                } else {
                                    match fetch_metadata_for_resolver_with_trace_detail(
                                        &client,
                                        &route_table,
                                        &canonical,
                                        &policy,
                                        false,
                                        trace_metadata_fetches,
                                    )
                                    .await
                                    {
                                        Ok(fetched) => {
                                            publish_direct_base_fact(
                                                shared_fact_cache.as_ref(),
                                                &route_table,
                                                &canonical,
                                                fetched.shared_fact,
                                            );
                                            Ok(insert_or_merge_cached_package_info(
                                                &shared_cache,
                                                canonical.clone(),
                                                fetched.info,
                                            ))
                                        }
                                        Err(error) => {
                                            if matches!(error, ResolveError::PackageNotFound { .. })
                                                && let Some(workspace) =
                                                    crate::provider::activate_workspace_fallback(
                                                        &shared_cache,
                                                        &canonical,
                                                    )
                                            {
                                                Ok(workspace)
                                            } else {
                                                Err(error)
                                            }
                                        }
                                    }
                                };
                                let res = peer_manifest_with_current_tags(
                                    &canonical,
                                    res,
                                    requirements_name_a_tag,
                                    peer_required_ranges
                                        .get(&canonical)
                                        .map_or(&[][..], Vec::as_slice),
                                    &revalidated_peers,
                                    &peer_exact_fallback_tried,
                                    &client,
                                    &route_table,
                                    &shared_cache,
                                    &policy,
                                )
                                .await;
                                (canonical, res)
                            }
                        })
                        .buffer_unordered(concurrency)
                        .collect()
                        .await;
                    let mut guard = prefetched_peer_results.lock();
                    for (canonical, result) in fetched_batch {
                        guard.insert(canonical, result);
                    }
                }
            }

            let client_drain = client.clone();
            let route_table_drain = route_table.clone();
            let shared_cache_drain = shared_cache.clone();
            let shared_fact_cache_drain = shared_fact_cache.clone();
            let policy_drain = policy.clone();
            let extension_overlay_drain = Arc::clone(&extension_overlay);
            let prefetched_drain = Arc::clone(&prefetched_peer_results);
            let revalidated_peers_drain = Arc::clone(&revalidated_peers);
            let peer_exact_fallback_tried_drain = Arc::clone(&peer_exact_fallback_tried);
            peer_prefetch_cursor = 0;
            let synthesized = drain_peer_requirements_one_pass(
                &mut state,
                auto_install_peers,
                move |canonical: CanonicalKey| {
                    let client = client_drain.clone();
                    let route_table = route_table_drain.clone();
                    let shared_cache = shared_cache_drain.clone();
                    let shared_fact_cache = shared_fact_cache_drain.clone();
                    let policy = policy_drain.clone();
                    let extension_overlay = Arc::clone(&extension_overlay_drain);
                    let prefetched = Arc::clone(&prefetched_drain);
                    let requirements_name_a_tag = peers_named_by_tag.contains(&canonical);
                    let peer_required_ranges = Arc::clone(&peer_required_ranges);
                    let revalidated_peers = Arc::clone(&revalidated_peers_drain);
                    let peer_exact_fallback_tried = Arc::clone(&peer_exact_fallback_tried_drain);
                    async move {
                        if let Some(result) = prefetched.lock().remove(&canonical) {
                            return result;
                        }
                        let fetched = async {
                            if let Some(info_arc) = cached_manifest_from_importer_or_facts(
                                &shared_cache,
                                shared_fact_cache.as_ref(),
                                &canonical,
                            ) && info_arc.versions_complete
                            {
                                return ensure_policy_metadata_for_cached_manifest(
                                    &canonical,
                                    info_arc,
                                    &client,
                                    &route_table,
                                    &shared_cache,
                                    &policy,
                                    trace_metadata_fetches,
                                )
                                .await;
                            }
                            let fetched = match fetch_metadata_for_resolver_with_trace_detail(
                                &client,
                                &route_table,
                                &canonical,
                                &policy,
                                false,
                                trace_metadata_fetches,
                            )
                            .await
                            {
                                Ok(fetched) => fetched,
                                Err(error) => {
                                    if matches!(error, ResolveError::PackageNotFound { .. })
                                        && let Some(workspace) =
                                            crate::provider::activate_workspace_fallback(
                                                &shared_cache,
                                                &canonical,
                                            )
                                    {
                                        return Ok(workspace);
                                    }
                                    return Err(error);
                                }
                            };
                            publish_direct_base_fact(
                                shared_fact_cache.as_ref(),
                                &route_table,
                                &canonical,
                                fetched.shared_fact,
                            );
                            let info_arc = fetched.info;
                            Ok(insert_or_merge_cached_package_info(
                                &shared_cache,
                                canonical.clone(),
                                info_arc,
                            ))
                        }
                        .await;
                        peer_manifest_with_current_tags(
                            &canonical,
                            fetched,
                            requirements_name_a_tag,
                            peer_required_ranges
                                .get(&canonical)
                                .map_or(&[][..], Vec::as_slice),
                            &revalidated_peers,
                            &peer_exact_fallback_tried,
                            &client,
                            &route_table,
                            &shared_cache,
                            &policy,
                        )
                        .await
                        .map(|info| extension_overlay.apply(&canonical, info))
                    }
                },
            )
            .await
            .inspect_err(|_| memory.failed_at_fixed_point = true)?;

            if synthesized.is_empty() && state.peer_requirements.is_empty() {
                metadata_jobs.abort_unpromoted_prefetches();
                break;
            }

            // Push synthesized ambient edges; the next iteration's
            // The next drain processes them via the regular cache-hit path
            // (the drain pre-populated `shared_cache` for every
            // canonical it touched).
            for edge in synthesized {
                state.task_queue.push_back(edge);
            }
            continue;
        }

        // ── Bounded await ───────────────────────────────────────
        // metadata_jobs is non-empty here (the termination guard handles the empty case).
        // Fetches finish concurrently, while graph mutations commit in
        // deterministic dispatch order.
        if let Some(joined) = record_manifest_wait(
            trace_metadata_fetches,
            &mut manifest_wait_ns,
            metadata_jobs.join_next(),
        )
        .await
        {
            let (request, mut result) = joined
                .map_err(|e| ResolveError::Internal(format!("metadata join failure: {e}")))?;
            if let Err(error) = &result {
                memory.record_failure(&request, error);
            }
            // Tarball speculation does not select graph nodes, so it can start
            // while earlier metadata requests still await deterministic commit.
            if let Ok(fetched) = &mut result
                && let (Some(tx), Some(speculation)) =
                    (spec_tx.as_ref(), fetched.speculation.take())
            {
                match tx.try_send((request.canonical.to_string(), speculation)) {
                    Ok(()) => tarball_dispatched_count += 1,
                    Err(tokio::sync::mpsc::error::TrySendError::Full((_, speculation))) => {
                        fetched.speculation = Some(speculation);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
            // When this manifest is blocked from deterministic commit behind an
            // earlier in-flight sequence, warm its likely direct children's
            // metadata concurrently without mutating resolution state or cache.
            if let Ok(fetched) = &result
                && ordered_metadata.is_blocked_behind_earlier(&request)
                && let Some(edges) = parked.get(&request)
            {
                prefetch_children_of_blocked_manifest(
                    edges,
                    &request.canonical,
                    &fetched.info,
                    &state.overrides,
                    &policy,
                    &extension_overlay,
                    &shared_cache,
                    shared_fact_cache.as_ref(),
                    &ordered_metadata,
                    &mut metadata_jobs,
                    &metadata_dispatch,
                    spec_tx.is_some(),
                );
            }
            ordered_metadata.queue_tracked(request, result)?;
            let mut completion = MetadataFetchCompletion {
                shared_cache: &shared_cache,
                shared_fact_cache: shared_fact_cache.as_ref(),
                route_table: &route_table,
                client: &client,
                counted_metadata_edge_misses: counted_metadata_edge_misses.as_mut(),
                trace_metadata_fetches,
                spec_tx: spec_tx.as_ref(),
                tarball_dispatched_count: &mut tarball_dispatched_count,
                parked: &mut parked,
                state: &mut state,
                pending_root_constraints: &mut pending_root_constraints,
            };
            ordered_metadata.commit_ready(&mut completion)?;
        }
    }

    if let Some(error) = state.take_required_deferred_failure() {
        memory.failed_at_fixed_point = true;
        return Err(error);
    }
    let resolver_ms = pass_start.elapsed().as_millis() as u64;

    let graph_finalization_started = trace_metadata_fetches.then(Instant::now);
    // Same shape as `resolve_greedy`'s tail — `cache` materializes
    // the SharedCache as `HashMap<_, Arc<_>>` for the install-side
    // tarball-url lookup; `into_resolved_packages` consumes state
    // and produces the deterministic Vec<ResolvedPackage>.
    let cache: HashMap<CanonicalKey, Arc<CachedPackageInfo>> = shared_cache
        .iter()
        .map(|entry| {
            let key = entry.key().clone();
            let info = extension_overlay.apply(&key, Arc::clone(entry.value()));
            (key, info)
        })
        .collect();
    rebind_deferred_optional_peers(&mut state, &cache);
    if state.union_declarations.is_none() {
        split_peer_context_nodes(&mut state, &cache);
    }
    let platform_skipped = state.platform_skipped;
    let root_aliases = std::mem::take(&mut state.root_aliases);
    let root_resolutions = state.root_resolutions();
    // Same drain semantic as walker arm: dedup + sort the ambient
    // install set so the install pipeline gets a clean, deterministic
    // list to union with `pkg.dependencies`.
    let mut ambient_peer_installs = std::mem::take(&mut state.ambient_peer_installs);
    ambient_peer_installs.sort();
    ambient_peer_installs.dedup();
    let removed_peers = std::mem::take(&mut state.removed_peers);
    // Same drain semantic as walker arm: best-effort peer conflicts
    // surface as warnings on the install pipeline.
    let mut peer_conflicts = std::mem::take(&mut state.peer_conflicts);
    peer_conflicts.sort_by(|a, b| a.canonical.cmp(&b.canonical));
    // Drain the override apply trace before `state` is moved by
    // `into_resolved_packages`. Same shape + order contract as the walker arm.
    let mut applied_overrides = state.overrides.take_hits();
    let override_warnings = state.overrides.take_warnings();
    let local_override_nodes: HashSet<lpm_common::ResolutionNodeId> = state
        .local_override_nodes
        .iter()
        .copied()
        .map(lpm_common::ResolutionNodeId::new)
        .collect();
    let work_stats = state.work_stats;
    let peer_timing = state.peer_work_stats.snapshot();
    let packages = state.into_resolved_packages(&cache, &root_aliases);
    if applied_overrides.iter().any(|hit| hit.to_version != "-") {
        let installed_names: HashSet<std::borrow::Cow<'_, str>> = packages
            .iter()
            .map(|package| package.package.as_canonical_cow())
            .collect();
        applied_overrides.retain(|hit| {
            if hit.to_version == "-" {
                true
            } else if let Some(alias) = crate::ranges::parse_npm_alias(&hit.to_version) {
                installed_names.contains(alias.target.as_str())
            } else {
                installed_names.contains(hit.package.as_str())
            }
        });
    }
    let (
        selected_package_count,
        selected_unique_canonical_count,
        selected_duplicate_canonical_count,
    ) = selected_package_cardinality(&packages);
    let graph_finalization_ns =
        graph_finalization_started.map_or(0, |started| duration_ns(started.elapsed()));
    let edge_expansion_ns = edge_drain_ns
        .saturating_sub(policy_hydration_ns)
        .saturating_sub(tree_policy_ns);

    let snap = lpm_registry::timing::snapshot();
    let policy_snap = crate::profile::policy_summary();
    Ok(ResolveResult {
        packages,
        cache: Arc::new(cache),
        applied_overrides,
        override_warnings,
        platform_skipped,
        root_aliases,
        root_resolutions,
        local_override_nodes,
        ambient_peer_installs,
        removed_peers,
        peer_conflicts,
        stage_timing: StageTiming {
            workspace_union: Default::default(),
            followup_rpc_ms: snap.metadata_rpc.as_millis() as u64,
            followup_rpc_count: snap.metadata_rpc_count,
            parse_ndjson_ms: snap.parse_ndjson.as_millis() as u64,
            pubgrub_ms: resolver_ms,
            // Under fusion, walker/escape-hatch fields are zero by
            // construction (no walker, no escape-hatch path). The total
            // RPC count lives in `dispatcher_rpc_count`.
            // `metadata_rpc_count` from the registry-side snapshot is a
            // sanity check — must equal dispatcher_rpc_count modulo the
            // fast-path-cache-hit ratio.
            walker_rpc_count: 0,
            escape_hatch_rpc_count: 0,
            dispatcher_rpc_count: dispatcher_rpc_count
                + tree_provider.dispatcher_rpc_count.load(Ordering::Relaxed),
            dispatcher_configured_fanout: u64::try_from(npm_fanout).unwrap_or(u64::MAX),
            dispatcher_exact_document_fanout: u64::try_from(
                metadata_concurrency.exact_document_limit(),
            )
            .unwrap_or(u64::MAX),
            dispatcher_concurrency_shared,
            dispatcher_inflight_high_water: metadata_fetch_telemetry
                .active_high_water
                .load(Ordering::Relaxed),
            dispatcher_pending_high_water: pending_high_water,
            dispatcher_semaphore_wait_count: metadata_fetch_telemetry
                .semaphore_wait_count
                .load(Ordering::Relaxed),
            dispatcher_semaphore_wait_ns: metadata_fetch_telemetry
                .semaphore_wait_ns
                .load(Ordering::Relaxed),
            parked_max_depth,
            tarball_dispatched_count: tarball_dispatched_count
                + tree_provider
                    .tarball_dispatched_count
                    .load(Ordering::Relaxed),
            peer_prefetch_count,
            work_edge_process_count: work_stats.edge_process_count,
            work_edge_reuse_count: work_stats.edge_reuse_count,
            work_edge_reuse_range_count: work_stats.edge_reuse_range_count,
            work_edge_reuse_exact_count: work_stats.edge_reuse_exact_count,
            work_node_allocated_count: work_stats.node_allocated_count,
            work_child_edge_enqueued_count: work_stats.child_edge_enqueued_count,
            work_peer_requirement_count: work_stats.peer_requirement_count,
            peer: peer_timing,
            tree_policy_ns,
            policy_hydration_ns,
            manifest_wait_ns,
            edge_expansion_ns,
            graph_finalization_ns,
            work_metadata_edge_miss_count: work_stats.metadata_edge_miss_count,
            work_metadata_edge_miss_direct_count: work_stats.metadata_edge_miss_direct_count,
            work_metadata_edge_miss_latest_known_count: work_stats
                .metadata_edge_miss_latest_known_count,
            work_metadata_edge_miss_latest_known_direct_count: work_stats
                .metadata_edge_miss_latest_known_direct_count,
            work_metadata_edge_miss_latest_satisfies_count: work_stats
                .metadata_edge_miss_latest_satisfies_count,
            work_metadata_edge_miss_latest_satisfies_direct_count: work_stats
                .metadata_edge_miss_latest_satisfies_direct_count,
            work_metadata_edge_miss_latest_matches_pick_count: work_stats
                .metadata_edge_miss_latest_matches_pick_count,
            work_metadata_edge_miss_latest_matches_pick_direct_count: work_stats
                .metadata_edge_miss_latest_matches_pick_direct_count,
            work_metadata_edge_miss_version_doc_policy_eligible_count: work_stats
                .metadata_edge_miss_version_doc_policy_eligible_count,
            work_metadata_edge_miss_version_doc_policy_eligible_direct_count: work_stats
                .metadata_edge_miss_version_doc_policy_eligible_direct_count,
            work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count:
                work_stats.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count,
            work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count:
                work_stats
                    .metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count,
            work_metadata_edge_miss_exact_count: work_stats.metadata_edge_miss_exact_count,
            work_metadata_edge_miss_star_count: work_stats.metadata_edge_miss_star_count,
            work_metadata_edge_miss_caret_count: work_stats.metadata_edge_miss_caret_count,
            work_metadata_edge_miss_tilde_count: work_stats.metadata_edge_miss_tilde_count,
            work_metadata_edge_miss_comparator_count: work_stats
                .metadata_edge_miss_comparator_count,
            work_metadata_edge_miss_complex_count: work_stats.metadata_edge_miss_complex_count,
            work_metadata_edge_miss_other_count: work_stats.metadata_edge_miss_other_count,
            selected_package_count,
            selected_unique_canonical_count,
            selected_duplicate_canonical_count,
            policy_release_age_ms: policy_snap.release_age.elapsed.as_millis() as u64,
            policy_release_age_checked_count: policy_snap.release_age.checked_count,
            policy_release_age_rejected_count: policy_snap.release_age.rejected_count,
            policy_release_age_missing_count: policy_snap.release_age.missing_count,
            policy_trust_ms: policy_snap.trust_policy.elapsed.as_millis() as u64,
            policy_trust_checked_count: policy_snap.trust_policy.checked_count,
            policy_trust_rejected_count: policy_snap.trust_policy.rejected_count,
        },
    })
}

#[cfg(test)]
mod release_age_hint_tests {
    use super::*;
    use crate::policy::TrustPolicyMode;

    #[test]
    fn release_age_names_from_root_deps_returns_direct_npm_targets_only() {
        let root_deps = HashMap::from_iter([
            ("plain".to_string(), "^1.0.0".to_string()),
            (
                "alias-local".to_string(),
                "npm:@scope/real@^2.0.0".to_string(),
            ),
            (
                "lpm".to_string(),
                "npm:@lpm.dev/acme.widget@^3.0.0".to_string(),
            ),
            ("unlisted".to_string(), "^4.0.0".to_string()),
        ]);
        let policy = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
            86_400,
            1_735_776_000,
            TrustPolicyMode::Off,
            [
                CanonicalKey::npm("plain"),
                CanonicalKey::npm("@scope/real"),
                CanonicalKey::lpm("acme", "widget"),
            ],
        );

        let names = release_age_names_from_root_deps(&root_deps, &policy);

        assert_eq!(names, vec!["@scope/real".to_string(), "plain".to_string()]);
    }

    #[test]
    fn release_age_names_from_root_deps_leaves_out_packages_a_workspace_union_only_loads_times_for()
    {
        let root_deps = HashMap::from_iter([("plain".to_string(), "^1.0.0".to_string())]);
        let importer = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
            86_400,
            1_735_776_000,
            TrustPolicyMode::Off,
            [CanonicalKey::npm("plain")],
        );
        let union = importer.for_workspace_union([&importer]);
        assert!(union.release_times_needed_for_package(&CanonicalKey::npm("plain")));

        let names = release_age_names_from_root_deps(&root_deps, &union);

        assert!(
            names.is_empty(),
            "the Worker trims named packages to versions past the cutoff: {names:?}"
        );
    }

    #[test]
    fn release_age_names_from_root_deps_returns_empty_when_release_age_is_off() {
        let root_deps = HashMap::from_iter([("plain".to_string(), "^1.0.0".to_string())]);
        let policy = ResolverPolicy::new(0, TrustPolicyMode::Off);

        let names = release_age_names_from_root_deps(&root_deps, &policy);

        assert!(names.is_empty());
    }
}

#[cfg(test)]
mod range_aware_worker_batch_tests {
    use super::*;

    #[test]
    fn worker_package_specs_from_root_deps_keeps_proxy_routed_npm_specs() {
        let root_deps = HashMap::from_iter([
            ("plain".to_string(), "^1.0.0".to_string()),
            (
                "alias-local".to_string(),
                "npm:@scope/real@^2.0.0".to_string(),
            ),
            (
                "lpm".to_string(),
                "npm:@lpm.dev/acme.widget@^3.0.0".to_string(),
            ),
        ]);
        let route_table = RouteTable::from_mode_only(RouteMode::Proxy);

        let specs = worker_package_specs_from_root_deps(&root_deps, &route_table);

        assert_eq!(
            specs,
            vec![
                ("@scope/real".to_string(), "^2.0.0".to_string()),
                ("plain".to_string(), "^1.0.0".to_string()),
            ]
        );
    }

    #[test]
    fn worker_package_specs_from_root_deps_skips_direct_npm_routes() {
        let root_deps = HashMap::from_iter([("plain".to_string(), "^1.0.0".to_string())]);
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);

        let specs = worker_package_specs_from_root_deps(&root_deps, &route_table);

        assert!(specs.is_empty());
    }

    #[test]
    fn worker_package_names_from_specs_dedupes_duplicate_package_ranges() {
        let specs = vec![
            ("shared".to_string(), "^1.0.0".to_string()),
            ("shared".to_string(), "^2.0.0".to_string()),
            ("other".to_string(), "*".to_string()),
        ];

        let names = worker_package_names_from_specs(&specs);

        assert_eq!(names, vec!["other".to_string(), "shared".to_string()]);
    }

    #[test]
    fn worker_package_specs_from_parked_edges_preserves_distinct_ranges() {
        let canonical = CanonicalKey::npm("shared");
        let mut parked = AHashMap::new();
        parked.insert(
            MetadataFetchKey::packument(canonical.clone()),
            vec![
                Edge {
                    parent: 0,
                    local_name: "shared".to_string(),
                    canonical: canonical.clone(),
                    range: NpmRange::parse("^1.0.0").expect("valid range"),
                    behavior: Default::default(),
                },
                Edge {
                    parent: 1,
                    local_name: "shared".to_string(),
                    canonical: canonical.clone(),
                    range: NpmRange::parse("^2.0.0").expect("valid range"),
                    behavior: Default::default(),
                },
                Edge {
                    parent: 2,
                    local_name: "shared".to_string(),
                    canonical: canonical.clone(),
                    range: NpmRange::parse("^1.0.0").expect("valid range"),
                    behavior: Default::default(),
                },
            ],
        );
        let candidates = vec![(canonical, "shared".to_string())];

        let specs = worker_package_specs_from_parked_edges(&candidates, &parked);

        assert_eq!(
            specs,
            vec![
                ("shared".to_string(), "^1.0.0".to_string()),
                ("shared".to_string(), "^2.0.0".to_string()),
            ]
        );
    }

    #[test]
    fn adjust_worker_specs_rewrites_range_to_preferred_version_and_skips_dist_tags() {
        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("shared"),
            vec![
                NpmVersion::parse("1.2.3").unwrap(),
                NpmVersion::parse("1.1.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));

        let mut specs = vec![
            ("shared".to_string(), "^1.0.0".to_string()),
            ("shared".to_string(), "legacy".to_string()),
            ("shared".to_string(), "1.1.0".to_string()),
            ("other".to_string(), "^1.0.0".to_string()),
        ];
        adjust_worker_specs_for_preferred_versions(&mut specs, &policy);

        assert_eq!(
            specs,
            vec![
                ("shared".to_string(), "1.2.3".to_string()),
                ("shared".to_string(), "legacy".to_string()),
                ("shared".to_string(), "1.1.0".to_string()),
                ("other".to_string(), "^1.0.0".to_string()),
            ]
        );

        // Transitive parked-edge worker spec adjustment must ignore direct pins.
        let mut direct = crate::DirectPinMap::new();
        direct.insert("shared".to_string(), NpmVersion::parse("1.1.0").unwrap());
        let direct_policy = policy
            .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct)))
            .with_enforced_locked_versions(true);
        let mut transitive_specs = vec![
            ("shared".to_string(), "^1.0.0".to_string()),
            ("shared".to_string(), "legacy".to_string()),
        ];
        adjust_worker_specs_for_preferred_versions(&mut transitive_specs, &direct_policy);
        assert_eq!(
            transitive_specs,
            vec![
                ("shared".to_string(), "1.2.3".to_string()),
                ("shared".to_string(), "legacy".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn preferred_locked_partial_metadata_settles_without_refetching_and_falls_back_when_missing()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Covered case: partial metadata has preferred 1.2.3 in `covered_ranges = {"1.2.3"}`
        // (matching what range-aware Worker batching produces after rewriting "^1.0.0" -> "1.2.3").
        // Resolution must settle from cache with zero HTTP fetches instead of looping.
        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("covered"),
            vec![NpmVersion::parse("1.2.3").unwrap()],
        );
        preferred.insert(
            CanonicalKey::npm("missing-preferred"),
            vec![
                NpmVersion::parse("1.2.3").unwrap(),
                NpmVersion::parse("1.1.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));

        let partial_covered = parse_partial_fetched_metadata(
            serde_json::from_value(serde_json::json!({
                "name": "covered",
                "dist-tags": { "latest": "1.5.0" },
                "versions": {
                    "1.2.3": { "name": "covered", "version": "1.2.3", "dependencies": {} }
                }
            }))
            .unwrap(),
            false,
            false,
            vec!["1.2.3".to_string()],
        );
        let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        shared_cache.insert(CanonicalKey::npm("covered"), partial_covered.info);

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let root_deps = HashMap::from_iter([("covered".to_string(), "^1.0.0".to_string())]);
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client),
            root_deps,
            crate::OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::clone(&shared_cache),
            false,
            true,
            policy.clone(),
        )
        .await
        .expect("covered preferred partial metadata must settle without HTTP fetches");
        assert_eq!(resolved.packages.len(), 1);
        assert_eq!(resolved.packages[0].version.to_string(), "1.2.3");
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "covered preferred partial metadata must not trigger follow-up HTTP requests"
        );

        // Uncovered case: partial metadata lacks preferred 1.2.3, so the resolver must fetch
        // the full packument once and fall back to the next locked version 1.1.0.
        Mock::given(method("GET"))
            .and(path("/missing-preferred"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "missing-preferred",
                "dist-tags": { "latest": "1.5.0" },
                "versions": {
                    "1.1.0": { "name": "missing-preferred", "version": "1.1.0", "dependencies": {} },
                    "1.5.0": { "name": "missing-preferred", "version": "1.5.0", "dependencies": {} }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let partial_missing = parse_partial_fetched_metadata(
            serde_json::from_value(serde_json::json!({
                "name": "missing-preferred",
                "dist-tags": { "latest": "1.5.0" },
                "versions": {
                    "1.5.0": { "name": "missing-preferred", "version": "1.5.0", "dependencies": {} }
                }
            }))
            .unwrap(),
            false,
            false,
            vec!["1.5.0".to_string()],
        );
        shared_cache.insert(CanonicalKey::npm("missing-preferred"), partial_missing.info);
        let root_deps_missing =
            HashMap::from_iter([("missing-preferred".to_string(), "^1.0.0".to_string())]);
        let resolved_missing = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            root_deps_missing,
            crate::OverrideSet::empty(),
            route_table,
            4,
            None,
            shared_cache,
            false,
            true,
            policy,
        )
        .await
        .expect("missing preferred version must fall back to full packument once");
        assert_eq!(resolved_missing.packages.len(), 1);
        assert_eq!(resolved_missing.packages[0].version.to_string(), "1.1.0");
    }

    #[tokio::test]
    async fn direct_route_second_exact_pin_uses_version_document_instead_of_full_packument() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dep/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "dep",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/dep/-/dep-1.0.0.tgz", server.uri()),
                    "integrity": "sha512-dep100"
                },
                "dependencies": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/mid/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "mid",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/mid/-/mid-1.0.0.tgz", server.uri()),
                    "integrity": "sha512-mid100"
                },
                "dependencies": { "dep": "1.1.0" }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dep/1.1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "dep",
                "version": "1.1.0",
                "dist": {
                    "tarball": format!("{}/dep/-/dep-1.1.0.tgz", server.uri()),
                    "integrity": "sha512-dep110"
                },
                "dependencies": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        // Full packument `/dep` must NOT be requested when `/dep/1.1.0` suffices.
        Mock::given(method("GET"))
            .and(path("/dep"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let root_deps = HashMap::from_iter([
            ("dep".to_string(), "1.0.0".to_string()),
            ("mid".to_string(), "1.0.0".to_string()),
        ]);
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            root_deps,
            crate::OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("second exact pin on direct route must fetch /dep/1.1.0");
        assert_eq!(resolved.packages.len(), 3);
    }
}

#[cfg(test)]
mod metadata_timeline_bound_tests {
    use super::*;

    #[test]
    fn stalled_ordered_commit_does_not_unbound_metadata_correlations() {
        let timeline = Arc::new(MetadataTimeline::default());
        let mut ordered = OrderedMetadataFetches::with_capacity(0);
        ordered.timeline = Some(Arc::clone(&timeline));
        for index in 0..MAX_METADATA_TIMELINE_REQUESTS * 2 {
            let key = CanonicalKey::npm(&format!("timeline-{index}"));
            assert!(ordered.start(&key).unwrap());
        }
        assert_eq!(
            ordered.next_dispatch_sequence as usize,
            MAX_METADATA_TIMELINE_REQUESTS * 2
        );
        assert_eq!(ordered.sequences.len(), MAX_METADATA_TIMELINE_REQUESTS * 2);
        assert_eq!(ordered.next_commit_sequence, 0);
        assert_eq!(
            timeline.lock().unwrap().len(),
            MAX_METADATA_TIMELINE_REQUESTS
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unusable_prefetched_ready_entry_is_evicted_on_exact_demand() {
        use crate::ManifestVersion;
        use crate::provider::CachedDistInfo;

        let mut jobs = MetadataFetchScheduler::new(
            Arc::new(tokio::sync::Semaphore::new(4)),
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        let canonical = CanonicalKey::npm("partial-pkg");
        let partial_info = CachedPackageInfo::from_manifest_versions(
            None,
            false,
            false,
            HashSet::new(),
            HashSet::new(),
            true,
            Some(NpmVersion::parse("2.0.0").unwrap()),
            vec![ManifestVersion {
                version: NpmVersion::parse("2.0.0").unwrap(),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: CachedDistInfo::default(),
            }],
        );
        jobs.prefetched_ready.insert(
            canonical.clone(),
            Ok(FetchedMetadata {
                info: Arc::new(partial_info),
                speculation: None,
                shared_fact: None,
                latest_version: Some(NpmVersion::parse("2.0.0").unwrap()),
                refused_exact_version: None,
            }),
        );

        let client = Arc::new(RegistryClient::new());
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,
            telemetry: &telemetry,
            timeline: None,

            replayed_failures: &AHashMap::new(),
        };

        // Demand exact version 1.0.0 which is NOT covered by the 2.0.0 partial prefetch.
        jobs.enqueue_preferred(
            &dispatch,
            canonical.clone(),
            Some("1.0.0".to_string()),
            false,
            None,
        );
        assert!(
            !jobs.prefetched_ready.contains_key(&canonical),
            "unusable prefetched_ready entry must be removed so stale partials cannot fill the cache cap"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn speculative_packument_failure_falls_back_to_promoted_exact_document_demand() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Full packument returns 404 after a short delay (non-retryable) while the
        // exact version endpoint succeeds.
        Mock::given(method("GET"))
            .and(path("/exact-fallback"))
            .respond_with(
                ResponseTemplate::new(404).set_delay(std::time::Duration::from_millis(40)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/exact-fallback/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "exact-fallback",
                "version": "1.0.0",
                "dependencies": {},
                "dist": {
                    "tarball": format!("{}/exact-fallback/-/exact-fallback-1.0.0.tgz", server.uri()),
                    "integrity": "sha512-exact"
                }
            })))
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,
            telemetry: &telemetry,
            timeline: None,

            replayed_failures: &AHashMap::new(),
        };
        let mut jobs = MetadataFetchScheduler::new(
            Arc::new(tokio::sync::Semaphore::new(4)),
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        let canonical = CanonicalKey::npm("exact-fallback");

        // Start a speculative full-packument prefetch first.
        assert!(jobs.enqueue_prefetch(&dispatch, canonical.clone(), None, None, false));
        // While the speculative packument is in flight, an exact-version demand joins.
        jobs.enqueue_preferred(
            &dispatch,
            canonical.clone(),
            Some("1.0.0".to_string()),
            false,
            None,
        );

        let (key, result) = jobs
            .join_next()
            .await
            .expect("promoted exact demand must complete")
            .expect("join must succeed");
        assert_eq!(key.canonical, canonical);
        let fetched =
            result.expect("exact-document demand must succeed after speculative packument failure");
        assert!(
            fetched
                .info
                .versions
                .iter()
                .any(|v| v.to_string() == "1.0.0")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn speculative_packument_failure_delivers_error_directly_to_promoted_plain_demand() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/missing-plain"))
            .respond_with(
                ResponseTemplate::new(404).set_delay(std::time::Duration::from_millis(40)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,
            telemetry: &telemetry,
            timeline: None,

            replayed_failures: &AHashMap::new(),
        };
        let mut jobs = MetadataFetchScheduler::new(
            Arc::new(tokio::sync::Semaphore::new(4)),
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        let canonical = CanonicalKey::npm("missing-plain");

        assert!(jobs.enqueue_prefetch(&dispatch, canonical.clone(), None, None, false));
        jobs.enqueue_preferred(&dispatch, canonical.clone(), None, false, None);

        let (key, result) = jobs
            .join_next()
            .await
            .expect("promoted plain demand must complete")
            .expect("join must succeed");
        assert_eq!(key.canonical, canonical);
        assert!(
            result.is_err(),
            "promoted plain demand must receive the packument error without retrying the same URL"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parallel_peer_prefetch_does_not_skip_required_unmet_peer_after_optional_consumer() {
        use crate::provider::CachedDistInfo;
        use crate::{ManifestPeerDependency, ManifestVersion};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for name in ["peer-a", "peer-b"] {
            Mock::given(method("GET"))
                .and(path(format!("/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": name,
                    "dist-tags": { "latest": "1.0.0" },
                    "versions": {
                        "1.0.0": {
                            "name": name,
                            "version": "1.0.0",
                            "dependencies": {}
                        }
                    }
                })))
                .mount(&server)
                .await;
        }

        let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        // Consumer 1 has optional peers on peer-a and peer-b; consumer 2 requires both.
        shared_cache.insert(
            CanonicalKey::npm("opt-host"),
            Arc::new(CachedPackageInfo::from_manifest_versions(
                None,
                true,
                true,
                HashSet::new(),
                HashSet::new(),
                true,
                Some(NpmVersion::parse("1.0.0").unwrap()),
                vec![ManifestVersion {
                    version: NpmVersion::parse("1.0.0").unwrap(),
                    dependencies: Vec::new(),
                    peer_dependencies: vec![
                        ManifestPeerDependency {
                            name: "peer-a".to_string(),
                            range: "^1.0.0".to_string(),
                            alias: None,
                            optional: true,
                        },
                        ManifestPeerDependency {
                            name: "peer-b".to_string(),
                            range: "^1.0.0".to_string(),
                            alias: None,
                            optional: true,
                        },
                    ],
                    node_engine: None,
                    platform: None,
                    dist: CachedDistInfo::default(),
                }],
            )),
        );
        shared_cache.insert(
            CanonicalKey::npm("req-host"),
            Arc::new(CachedPackageInfo::from_manifest_versions(
                None,
                true,
                true,
                HashSet::new(),
                HashSet::new(),
                true,
                Some(NpmVersion::parse("1.0.0").unwrap()),
                vec![ManifestVersion {
                    version: NpmVersion::parse("1.0.0").unwrap(),
                    dependencies: Vec::new(),
                    peer_dependencies: vec![
                        ManifestPeerDependency {
                            name: "peer-a".to_string(),
                            range: "^1.0.0".to_string(),
                            alias: None,
                            optional: false,
                        },
                        ManifestPeerDependency {
                            name: "peer-b".to_string(),
                            range: "^1.0.0".to_string(),
                            alias: None,
                            optional: false,
                        },
                    ],
                    node_engine: None,
                    platform: None,
                    dist: CachedDistInfo::default(),
                }],
            )),
        );

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let roots = HashMap::from([
            ("opt-host".to_string(), "1.0.0".to_string()),
            ("req-host".to_string(), "1.0.0".to_string()),
        ]);
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            roots,
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            4,
            None,
            shared_cache,
            true,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("resolution with optional + required peer consumers must succeed");

        assert!(
            resolved
                .packages
                .iter()
                .any(|pkg| pkg.package.canonical_name() == "peer-a")
        );
        assert!(
            resolved
                .packages
                .iter()
                .any(|pkg| pkg.package.canonical_name() == "peer-b")
        );
    }

    #[tokio::test]
    async fn failed_preferred_range_prefetch_falls_back_for_promoted_plain_demand() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // `/pkg/latest` fails with HTTP 401 (`LpmError::AuthRequired`, a hard error that
        // propagates out of `fetch_npm_preferred_latest` instead of soft-falling-back)
        // after a short delay so the plain demand promotes onto the in-flight preferred
        // prefetch; the promoted plain demand must then fall back to its own `/pkg` fetch.
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_delay(Duration::from_millis(60))
                    .set_body_string("unauthorized latest endpoint"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "pkg",
                        "version": "1.0.0",
                        "dependencies": {}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::from_mode_only(RouteMode::Direct);
        let policy = ResolverPolicy::default();
        let telemetry = Arc::new(MetadataFetchTelemetry::default());
        let dispatch = MetadataFetchDispatch {
            client: &client,
            route_table: &route_table,
            policy: &policy,
            trace_metadata_fetches: false,
            telemetry: &telemetry,
            timeline: None,

            replayed_failures: &AHashMap::new(),
        };
        let mut scheduler = MetadataFetchScheduler::new(
            Arc::new(tokio::sync::Semaphore::new(4)),
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        let canonical = CanonicalKey::npm("pkg");
        let range = NpmRange::parse("^1.0.0").unwrap();
        assert!(
            scheduler.enqueue_prefetch(&dispatch, canonical.clone(), None, Some(range), false,)
        );
        assert!(scheduler.prefetch_inflight.contains(&canonical));

        // Promote a plain packument demand while the preferred-range prefetch is in flight.
        scheduler.enqueue(&dispatch, canonical.clone(), None, false);
        assert!(scheduler.promoted_prefetches.contains_key(&canonical));

        let (_, result) = scheduler
            .join_next()
            .await
            .expect("promoted demand must complete")
            .expect("worker task must not panic");
        let fetched = result.expect(
            "promoted plain demand must fall back to full packument instead of inheriting /latest prefetch failure",
        );
        assert!(fetched.info.version_view("1.0.0").is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn preferred_locked_exact_firewall_refusal_falls_back_to_history_without_looping() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/shared/1.0.0"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": "blocked_by_lpm_firewall",
                "package": "shared@1.0.0",
                "verdict": "malicious",
                "reason": "the registry policy refused this download"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/shared"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "shared",
                "dist-tags": { "latest": "1.1.0" },
                "versions": {
                    "1.0.0": {
                        "name": "shared",
                        "version": "1.0.0",
                        "dependencies": {},
                        "dist": {
                            "tarball": "https://example.invalid/shared-1.0.0.tgz",
                            "integrity": "sha512-blocked"
                        }
                    },
                    "1.1.0": {
                        "name": "shared",
                        "version": "1.1.0",
                        "dependencies": {},
                        "dist": {
                            "tarball": "https://example.invalid/shared-1.1.0.tgz",
                            "integrity": "sha512-allowed"
                        }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("shared"),
            vec![NpmVersion::parse("1.0.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));
        let client = Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let result = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("shared".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .expect("firewall refusal on preferred locked exact must fall back to packument");

        let versions: Vec<String> = result
            .packages
            .iter()
            .filter(|pkg| pkg.package.canonical_name() == "shared")
            .map(|pkg| pkg.version.to_string())
            .collect();
        assert_eq!(versions, vec!["1.1.0".to_string()]);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn enforced_locked_version_missing_from_stale_cache_revalidates_instead_of_downgrading() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dep-b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "dep-b",
                "dist-tags": { "latest": "1.2.0" },
                "versions": {
                    "1.0.0": { "name": "dep-b", "version": "1.0.0", "dependencies": {} },
                    "1.2.0": { "name": "dep-b", "version": "1.2.0", "dependencies": {} }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("dep-b"),
            vec![NpmVersion::parse("1.2.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);

        // Seed shared cache with stale mirror metadata that only knows 1.0.0.
        let stale: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "dep-b",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": { "name": "dep-b", "version": "1.0.0", "dependencies": {} }
            }
        }))
        .unwrap();
        let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        shared_cache.insert(
            CanonicalKey::npm("dep-b"),
            Arc::new(parse_owned_metadata_to_cache_info(stale)),
        );

        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_prefer_offline(true)
                .with_cache_dir(None),
        );
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("dep-b".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            shared_cache,
            false,
            true,
            policy,
        )
        .await
        .expect("enforced locked version must revalidate stale cache");
        assert_eq!(resolved.packages.len(), 1);
        assert_eq!(resolved.packages[0].version.to_string(), "1.2.0");
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn enforced_locked_version_missing_from_mirror_packument_uses_exact_fallback_or_fails_without_downgrade()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Packument listing lags and only lists 1.0.0, while exact endpoint serves 1.2.0.
        Mock::given(method("GET"))
            .and(path("/lagging"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "lagging",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "lagging", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/lagging/1.2.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "lagging",
                "version": "1.2.0",
                "dependencies": {}
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Truly missing locked version: neither packument nor exact endpoint has 1.2.0.
        Mock::given(method("GET"))
            .and(path("/gone"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "gone",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "gone", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gone/1.2.0"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("lagging"),
            vec![NpmVersion::parse("1.2.0").unwrap()],
        );
        preferred.insert(
            CanonicalKey::npm("gone"),
            vec![NpmVersion::parse("1.2.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);

        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client),
            HashMap::from([("lagging".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy.clone(),
        )
        .await
        .expect("exact-version fallback must recover lagging mirror listing");
        assert_eq!(resolved.packages[0].version.to_string(), "1.2.0");

        let err = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("gone".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .err()
        .expect("unavailable locked version must fail rather than downgrade to 1.0.0")
        .to_string();
        assert!(
            err.contains("locked version 1.2.0") && err.contains("gone"),
            "unexpected error: {err}"
        );
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn enforced_locked_two_majors_on_lagging_mirror_both_use_exact_fallback() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/multi"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "multi",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": { "name": "multi", "version": "1.0.0", "dependencies": {} },
                    "2.0.0": { "name": "multi", "version": "2.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        for ver in ["1.2.0", "2.1.0"] {
            Mock::given(method("GET"))
                .and(path(format!("/multi/{ver}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": "multi",
                    "version": ver,
                    "dependencies": {}
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/consumer-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "consumer-a",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "consumer-a",
                        "version": "1.0.0",
                        "dependencies": { "multi": "^1.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/consumer-b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "consumer-b",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "consumer-b",
                        "version": "1.0.0",
                        "dependencies": { "multi": "^2.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("multi"),
            vec![
                NpmVersion::parse("2.1.0").unwrap(),
                NpmVersion::parse("1.2.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([
                ("consumer-a".to_string(), "1.0.0".to_string()),
                ("consumer-b".to_string(), "1.0.0".to_string()),
            ]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .expect("both locked majors must be recovered via per-version exact fallback");

        let mut multi_versions: Vec<String> = resolved
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "multi")
            .map(|p| p.version.to_string())
            .collect();
        multi_versions.sort();
        assert_eq!(multi_versions, vec!["1.2.0", "2.1.0"]);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn enforced_locked_peer_missing_from_registry_fails_without_downgrade() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plugin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "plugin",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "plugin",
                        "version": "1.0.0",
                        "peerDependencies": { "host-peer": "^1.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/host-peer"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "host-peer",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "host-peer", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/host-peer/1.2.0"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("host-peer"),
            vec![NpmVersion::parse("1.2.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let err = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("plugin".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            policy,
        )
        .await
        .err()
        .expect("unavailable locked peer version must fail instead of downgrading to 1.0.0")
        .to_string();
        assert!(
            err.contains("locked version 1.2.0") && err.contains("host-peer"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn preferred_locked_exact_picks_lowest_preferred_version_under_lowest_direct() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "pkg",
                "version": "1.0.0",
                "dependencies": {},
                "dist": {
                    "tarball": "https://example.invalid/pkg-1.0.0.tgz",
                    "integrity": "sha512-lowest"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pkg/1.5.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "pkg",
                "version": "1.5.0",
                "dependencies": {},
                "dist": {
                    "tarball": "https://example.invalid/pkg-1.5.0.tgz",
                    "integrity": "sha512-highest"
                }
            })))
            .expect(0)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("pkg"),
            vec![
                NpmVersion::parse("1.5.0").unwrap(),
                NpmVersion::parse("1.0.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_resolution_mode(crate::ResolutionMode::LowestDirect)
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));
        let client = Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let result = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("pkg".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .expect("lowest-direct preferred locked exact must resolve lowest preferred version");

        let versions: Vec<String> = result
            .packages
            .iter()
            .filter(|pkg| pkg.package.canonical_name() == "pkg")
            .map(|pkg| pkg.version.to_string())
            .collect();
        assert_eq!(versions, vec!["1.0.0".to_string()]);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn default_mode_lagging_peer_listing_recovers_locked_peer_via_exact_endpoint() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plugin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "plugin",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "plugin",
                        "version": "1.0.0",
                        "peerDependencies": { "host-peer": "^1.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/host-peer"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "host-peer",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "host-peer", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/host-peer/1.2.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "host-peer",
                "version": "1.2.0",
                "dependencies": {},
                "dist": {
                    "tarball": format!("{}/host-peer/-/host-peer-1.2.0.tgz", server.uri()),
                    "integrity": "sha512-peer120"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("host-peer"),
            vec![NpmVersion::parse("1.2.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("plugin".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            policy,
        )
        .await
        .expect("default-mode lagging peer listing must recover locked 1.2.0 via exact endpoint");

        let peer_versions: Vec<String> = resolved
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "host-peer")
            .map(|p| p.version.to_string())
            .collect();
        assert_eq!(peer_versions, vec!["1.2.0"]);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn lowest_direct_lagging_listing_recovers_lowest_locked_version() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "pkg",
                "dist-tags": { "latest": "1.2.0" },
                "versions": {
                    "1.2.0": { "name": "pkg", "version": "1.2.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pkg/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "pkg",
                "version": "1.0.0",
                "dependencies": {},
                "dist": {
                    "tarball": format!("{}/pkg/-/pkg-1.0.0.tgz", server.uri()),
                    "integrity": "sha512-lowest100"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("pkg"),
            vec![
                NpmVersion::parse("1.2.0").unwrap(),
                NpmVersion::parse("1.0.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_resolution_mode(crate::ResolutionMode::LowestDirect)
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("pkg".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .expect("lowest-direct lagging listing must recover locked 1.0.0 via exact endpoint");

        let versions: Vec<String> = resolved
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "pkg")
            .map(|p| p.version.to_string())
            .collect();
        assert_eq!(versions, vec!["1.0.0"]);
        server.verify().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_locked_version_http_403_propagates_auth_error_instead_of_missing_locked() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/private-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "private-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "private-pkg", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/private-pkg/1.1.0"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("private-pkg"),
            vec![NpmVersion::parse("1.1.0").unwrap()],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let err = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([("private-pkg".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .err()
        .expect("HTTP 403 on exact endpoint must fail")
        .to_string();
        assert!(
            !err.contains("refusing to silently downgrade"),
            "HTTP 403 must not be misclassified as MissingLockedVersion: {err}"
        );
        assert!(
            err.contains("403") || err.to_ascii_lowercase().contains("forbidden"),
            "error should surface HTTP 403 status: {err}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exact_locked_version_persistent_403_is_bounded_across_multiple_optional_edges() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Counting403 {
            hits: Arc<AtomicUsize>,
            order: Arc<std::sync::Mutex<Vec<&'static str>>>,
        }
        impl Respond for Counting403 {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.hits.fetch_add(1, Ordering::SeqCst);
                self.order.lock().unwrap().push("2.1.0");
                ResponseTemplate::new(403).set_body_string("forbidden")
            }
        }

        struct RecordingV3 {
            body: serde_json::Value,
            order: Arc<std::sync::Mutex<Vec<&'static str>>>,
        }
        impl Respond for RecordingV3 {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.order.lock().unwrap().push("3.0.0");
                ResponseTemplate::new(200).set_body_json(self.body.clone())
            }
        }

        let server = MockServer::start().await;
        let request_order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        // Multiple optional consumers at depth 1 depend on `multi@^2.0.0` while
        // `multi@^1.0.0` is at depth 0 (so `multi` is already in
        // `refreshes.refreshed` when the `^2.0.0` optional edges are evaluated),
        // and a deeper required chain `deep-a -> deep-b -> multi@^3.0.0` reaches
        // `multi@^3.0.0` AFTER the persistent 403s on `multi@2.1.0`.
        for idx in 1..=5 {
            let name = format!("opt-consumer-{idx}");
            Mock::given(method("GET"))
                .and(path(format!("/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": name,
                    "dist-tags": { "latest": "1.0.0" },
                    "versions": {
                        "1.0.0": {
                            "name": name,
                            "version": "1.0.0",
                            "optionalDependencies": { "multi": "^2.0.0" }
                        }
                    }
                })))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/deep-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "deep-a",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "deep-a",
                        "version": "1.0.0",
                        "dependencies": { "deep-b": "1.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/deep-b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "deep-b",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "deep-b",
                        "version": "1.0.0",
                        "dependencies": { "multi": "^3.0.0" }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/multi"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "multi",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "multi", "version": "1.0.0", "dependencies": {} }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/multi/1.2.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "multi",
                "version": "1.2.0",
                "dependencies": {},
                "dist": {
                    "tarball": format!("{}/multi/-/multi-1.2.0.tgz", server.uri()),
                    "integrity": "sha512-multi120"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let exact_210_hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/multi/2.1.0"))
            .respond_with(Counting403 {
                hits: Arc::clone(&exact_210_hits),
                order: Arc::clone(&request_order),
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/multi/3.0.0"))
            .respond_with(RecordingV3 {
                body: serde_json::json!({
                    "name": "multi",
                    "version": "3.0.0",
                    "dependencies": {},
                    "dist": {
                        "tarball": format!("{}/multi/-/multi-3.0.0.tgz", server.uri()),
                        "integrity": "sha512-multi300"
                    }
                }),
                order: Arc::clone(&request_order),
            })
            .expect(1)
            .mount(&server)
            .await;

        let mut preferred = crate::PreferredVersionMap::new();
        preferred.insert(
            CanonicalKey::npm("multi"),
            vec![
                NpmVersion::parse("3.0.0").unwrap(),
                NpmVersion::parse("2.1.0").unwrap(),
                NpmVersion::parse("1.2.0").unwrap(),
            ],
        );
        let policy = ResolverPolicy::default()
            .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
            .with_enforced_locked_versions(true);
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={}/\n", server.uri()),
            "test",
            &|_| None,
        );
        let route_table = RouteTable::new(RouteMode::Direct, npmrc).unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(None));

        let mut deps = HashMap::from([
            ("multi".to_string(), "^1.0.0".to_string()),
            ("deep-a".to_string(), "1.0.0".to_string()),
        ]);
        for idx in 1..=5 {
            deps.insert(format!("opt-consumer-{idx}"), "1.0.0".to_string());
        }
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            deps,
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            policy,
        )
        .await
        .expect("optional edges failing with 403 should skip cleanly without poisoning other locked majors");

        let mut multi_versions: Vec<String> = resolved
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "multi")
            .map(|p| p.version.to_string())
            .collect();
        multi_versions.sort();
        assert_eq!(multi_versions, vec!["1.2.0", "3.0.0"]);
        let hits = exact_210_hits.load(Ordering::SeqCst);
        assert!(
            hits <= 2,
            "persistent 403 on exact locked version fallback must be bounded to MAX_REFRESH_ATTEMPTS_PER_PASS (<= 2), got {hits}"
        );
        let observed_order = request_order.lock().unwrap().clone();
        let last_210 = observed_order
            .iter()
            .rposition(|v| *v == "2.1.0")
            .expect("expected 2.1.0 exact fallback requests");
        let first_300 = observed_order
            .iter()
            .position(|v| *v == "3.0.0")
            .expect("expected 3.0.0 exact fallback request");
        assert!(
            last_210 < first_300,
            "expected /multi/3.0.0 to run after /multi/2.1.0 403s, got order: {observed_order:?}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn second_range_miss_merges_targeted_local_projection_without_full_history_decode() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let mut multi_versions = serde_json::Map::new();
        for minor in 0..120u64 {
            let ver = format!("1.{minor}.0");
            multi_versions.insert(
                ver.clone(),
                serde_json::json!({
                    "name": "mega-multi",
                    "version": ver,
                    "dependencies": {},
                    "dist": {
                        "tarball": format!("{}/mega-multi/-/mega-multi-1.{minor}.0.tgz", server.uri()),
                        "integrity": format!("sha512-mega1-{minor}-padding-bytes-for-sparse-projection")
                    }
                }),
            );
        }
        for minor in 0..20u64 {
            let ver = format!("2.{minor}.0");
            multi_versions.insert(
                ver.clone(),
                serde_json::json!({
                    "name": "mega-multi",
                    "version": ver,
                    "dependencies": {},
                    "dist": {
                        "tarball": format!("{}/mega-multi/-/mega-multi-2.{minor}.0.tgz", server.uri()),
                        "integrity": format!("sha512-mega2-{minor}-padding-bytes-for-sparse-projection")
                    }
                }),
            );
        }

        // First install warms the disk cache + `.projection` for `mega-multi` and `consumer-old`.
        Mock::given(method("GET"))
            .and(path("/mega-multi"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "mega-multi",
                "dist-tags": { "latest": "2.19.0" },
                "versions": multi_versions
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/mega-multi/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "mega-multi",
                "version": "2.19.0",
                "dependencies": {},
                "dist": {
                    "tarball": format!("{}/mega-multi/-/mega-multi-2.19.0.tgz", server.uri()),
                    "integrity": "sha512-mega2-19-padding-bytes-for-sparse-projection"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/consumer-old"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "consumer-old",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "consumer-old",
                        "version": "1.0.0",
                        "dependencies": {
                            "mega-multi": "^1.50.0"
                        },
                        "dist": {
                            "tarball": format!("{}/consumer-old/-/consumer-old-1.0.0.tgz", server.uri()),
                            "integrity": "sha512-consumer-old-100"
                        }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/consumer-old/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "consumer-old",
                "version": "1.0.0",
                "dependencies": {
                    "mega-multi": "^1.50.0"
                },
                "dist": {
                    "tarball": format!("{}/consumer-old/-/consumer-old-1.0.0.tgz", server.uri()),
                    "integrity": "sha512-consumer-old-100"
                }
            })))
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let warm_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        // Prime the complete `.projection` for `mega-multi` and `consumer-old`.
        let _ = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&warm_client),
            HashMap::from([
                ("mega-multi".to_string(), "^1.50.0".to_string()),
                ("consumer-old".to_string(), "^1.0.0".to_string()),
            ]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("cold priming resolution should succeed");
        warm_client.flush_pending_cache_writes().await;

        // Second resolve uses a brand-new client pointing at the same warm cache
        // directory after resetting the mock server so any network fallback fails.
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        server.reset().await;

        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([
                ("mega-multi".to_string(), "^2.0.0".to_string()),
                ("consumer-old".to_string(), "^1.0.0".to_string()),
            ]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("warm resolution with 2nd-range miss must succeed purely from local projections");

        let mut mega_versions: Vec<String> = resolved
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "mega-multi")
            .map(|p| p.version.to_string())
            .collect();
        mega_versions.sort();
        assert_eq!(mega_versions, vec!["1.119.0", "2.19.0"]);

        let mega_info = resolved
            .cache
            .get(&CanonicalKey::npm("mega-multi"))
            .expect("mega-multi must be in resolver cache");
        assert!(
            !mega_info.versions_complete,
            "2nd-range sparse merge must keep partial cache entry instead of decoding all 140 versions"
        );
        assert!(
            mega_info.versions.len() <= 3,
            "expected <= 3 merged versions in partial cache, got {}",
            mega_info.versions.len()
        );
        assert!(mega_info.covered_ranges.contains("^2.0.0"));
        assert!(mega_info.covered_ranges.contains("^1.50.0"));
    }

    #[tokio::test]
    async fn incomplete_preferred_projection_resolves_newest_matching_version_for_broader_range() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let padding = "x".repeat(4096);
        let mut versions = serde_json::Map::new();
        for patch in 0..80u32 {
            let v = format!("0.1.{patch}");
            versions.insert(
                v.clone(),
                serde_json::json!({
                    "name": "mega-range",
                    "version": v,
                    "description": padding,
                    "dist": {
                        "tarball": format!("{}/mega-range/-/mega-range-{v}.tgz", server.uri()),
                        "integrity": format!("sha512-pad-{patch}")
                    }
                }),
            );
        }
        for v in ["1.2.0", "1.2.5", "1.9.0", "2.0.0"] {
            versions.insert(
                v.to_string(),
                serde_json::json!({
                    "name": "mega-range",
                    "version": v,
                    "dist": {
                        "tarball": format!("{}/mega-range/-/mega-range-{v}.tgz", server.uri()),
                        "integrity": format!("sha512-mega-{v}")
                    }
                }),
            );
        }
        let packument = serde_json::json!({
            "name": "mega-range",
            "dist-tags": { "latest": "2.0.0" },
            "versions": versions
        });
        assert!(
            packument.to_string().len() > 256 * 1024,
            "packument must exceed the 256 KiB preferred-cache threshold"
        );
        Mock::given(method("GET"))
            .and(path("/mega-range"))
            .respond_with(ResponseTemplate::new(200).set_body_json(packument))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/mega-range/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "mega-range",
                "version": "2.0.0",
                "dist": {
                    "tarball": format!("{}/mega-range/-/mega-range-2.0.0.tgz", server.uri()),
                    "integrity": "sha512-mega-2.0.0"
                }
            })))
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let warm_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let primed = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&warm_client),
            HashMap::from([("mega-range".to_string(), "~1.2.0".to_string())]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("priming resolution with ~1.2.0 should succeed");
        warm_client.flush_pending_cache_writes().await;
        assert_eq!(primed.packages[0].version.to_string(), "1.2.5");

        let next_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let resolved = resolve_greedy_fused_with_cache_options_and_policy(
            next_client,
            HashMap::from([("mega-range".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("broader ^1.0.0 resolution must succeed");
        assert_eq!(
            resolved.packages[0].version.to_string(),
            "1.9.0",
            "must resolve 1.9.0 rather than stale 1.2.5 from incomplete preferred projection"
        );
    }

    #[tokio::test]
    async fn memory_cached_exact_version_resolution_never_binds_stale_integrity_to_revalidated_projection()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let mount_exact = |integrity: &'static str| {
            Mock::given(method("GET"))
                .and(path("/exact-reval/1.0.0"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": "exact-reval",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/exact-reval/-/exact-reval-1.0.0.tgz", server.uri()),
                        "integrity": integrity
                    }
                })))
        };
        mount_exact("sha512-old-integrity").mount(&server).await;

        let cache_dir = tempfile::tempdir().unwrap();
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

        let client_a = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf()))
                .clone_with_metadata_memory_cache(),
        );
        let first = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client_a),
            HashMap::from([("exact-reval".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("client A initial resolve should succeed");
        client_a.flush_pending_cache_writes().await;
        assert_eq!(
            first.packages[0].integrity.as_deref(),
            Some("sha512-old-integrity")
        );

        // Server now serves updated integrity; client B force-revalidates on disk.
        server.reset().await;
        mount_exact("sha512-new-integrity").mount(&server).await;

        let client_b = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf()))
                .with_force_revalidate_metadata(true),
        );
        let revalidated = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client_b),
            HashMap::from([("exact-reval".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("client B revalidation should succeed");
        client_b.flush_pending_cache_writes().await;
        assert_eq!(
            revalidated.packages[0].integrity.as_deref(),
            Some("sha512-new-integrity")
        );

        // Remove the `.projection` written by client B so if client A publishes
        // from its in-memory hit, it would bind its stale integrity to client B's
        // on-disk content_id!
        for entry in std::fs::read_dir(cache_dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.to_string_lossy().contains(".projection") {
                std::fs::remove_file(path).unwrap();
            }
        }

        // Client A resolves again from its in-memory cache (still holds old integrity).
        let _ = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client_a),
            HashMap::from([("exact-reval".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("client A memory-cached resolve should succeed");
        client_a.flush_pending_cache_writes().await;

        // Client C reads from the shared cache dir (offline) and MUST observe new integrity.
        server.reset().await;
        let client_c = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let observed = resolve_greedy_fused_with_cache_options_and_policy(
            client_c,
            HashMap::from([("exact-reval".to_string(), "1.0.0".to_string())]),
            OverrideSet::empty(),
            route_table,
            4,
            None,
            Arc::new(dashmap::DashMap::new()),
            false,
            true,
            ResolverPolicy::default(),
        )
        .await
        .expect("client C resolve from warm cache should succeed");
        assert_eq!(
            observed.packages[0].integrity.as_deref(),
            Some("sha512-new-integrity"),
            "client C must never observe stale integrity bound by client A's in-memory hit"
        );
    }
}
