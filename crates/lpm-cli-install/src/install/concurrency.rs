use lpm_linker::MaterializedPackage;
use tracing::Instrument as _;

use super::*;

pub(super) const V2_CACHE_CHECK_MAX_CONCURRENCY: usize = 16;
pub(super) const V2_LINK_TASK_MAX_CONCURRENCY: usize = 16;
const ENV_V2_LINK_TASKS: &str = "LPM_V2_LINK_TASKS";

pub(super) fn v2_cache_check_concurrency(candidate_count: usize) -> usize {
    let parallelism = lpm_common::resources::effective_cpu_count();
    lpm_common::resources::blocking_pool_batch_workers(
        parallelism.clamp(1, V2_CACHE_CHECK_MAX_CONCURRENCY),
    )
    .min(candidate_count.max(1))
}

pub(super) fn v2_link_task_concurrency(target_count: usize) -> usize {
    v2_link_task_concurrency_with_limit(target_count, V2_LINK_TASK_MAX_CONCURRENCY)
}

pub(super) fn v2_cached_link_task_concurrency(target_count: usize) -> usize {
    if let Some(configured) = std::env::var(ENV_V2_LINK_TASKS)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|value| *value > 0)
    {
        return configured.min(target_count.max(1));
    }
    let parallelism = lpm_common::resources::effective_cpu_count();
    #[cfg(target_os = "macos")]
    let desired = parallelism.clamp(2, 4);
    #[cfg(not(target_os = "macos"))]
    let desired = parallelism.clamp(1, 8);
    lpm_common::resources::blocking_pool_batch_workers(desired).min(target_count.max(1))
}

fn v2_link_task_concurrency_with_limit(target_count: usize, limit: usize) -> usize {
    if let Some(configured) = std::env::var(ENV_V2_LINK_TASKS)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|value| *value > 0)
    {
        return configured.min(target_count.max(1));
    }
    let parallelism = lpm_common::resources::effective_cpu_count();
    #[cfg(any(target_os = "linux", windows))]
    let desired = parallelism.saturating_mul(2).clamp(1, limit);
    #[cfg(not(any(target_os = "linux", windows)))]
    let desired = parallelism.clamp(1, limit);
    lpm_common::resources::blocking_pool_batch_workers(desired).min(target_count.max(1))
}

pub(super) struct V2ReusablePrevalidation {
    hits: V2ReusableObjects,
    pub(super) candidate_count: usize,
    pub(super) hit_count: usize,
    pub(super) concurrency: usize,
    pub(super) validation_timings: V2ReusableValidationTimings,
}

enum V2ReusableObjects {
    Local(HashMap<String, lpm_store::v2::ReusableObject>),
    Workspace(Box<workspace_materialization::ObjectValidationSnapshot>),
}

impl V2ReusablePrevalidation {
    pub(super) fn reusable(&self, source_sri: &str) -> Option<lpm_store::v2::ReusableObject> {
        match &self.hits {
            V2ReusableObjects::Local(hits) => hits.get(source_sri).cloned(),
            V2ReusableObjects::Workspace(snapshot) => snapshot.reusable(source_sri),
        }
    }

    pub(super) fn empty() -> Self {
        Self {
            hits: V2ReusableObjects::Local(HashMap::new()),
            candidate_count: 0,
            hit_count: 0,
            concurrency: 0,
            validation_timings: V2ReusableValidationTimings::default(),
        }
    }
}

#[derive(Debug)]
pub(super) struct V2LinkTaskResult {
    pub(super) materialized: MaterializedPackage,
    pub(super) freshly_populated: bool,
    pub(super) ms: u128,
    pub(super) timings: lpm_store::v2::LinkEntryTimings,
    pub(super) waits: super::timing::LinkTaskWaits,
    /// Another task or importer performed this entry's link, and this one
    /// used its result.
    pub(super) joined: bool,
    pub(super) manifest_identity: lpm_store::v2::WarmManifestIdentity,
}

pub(super) type LinkHandle =
    tokio::task::JoinHandle<Result<(MaterializedPackage, lpm_linker::OnePackageResult), LpmError>>;

pub(super) enum V2LinkHandle {
    Ready(Box<V2LinkTaskResult>),
    Task(tokio::task::JoinHandle<Result<V2LinkTaskResult, LpmError>>),
    Batched(tokio::sync::oneshot::Receiver<Result<V2LinkTaskResult, LpmError>>),
    Workspace(workspace_materialization::WorkspaceLinkHandle),
}

impl V2LinkHandle {
    pub(super) fn dispatched(&self) -> bool {
        match self {
            Self::Ready(_) | Self::Task(_) | Self::Batched(_) => true,
            Self::Workspace(handle) => handle.performed(),
        }
    }

    pub(super) async fn wait(self) -> Result<V2LinkTaskResult, LpmError> {
        match self {
            Self::Ready(result) => Ok(*result),
            Self::Task(handle) => handle.await.map_err(|error| {
                LpmError::Internal(format!("virtual-store link task panicked: {error}"))
            })?,
            Self::Batched(receiver) => receiver.await.map_err(|_| {
                LpmError::Internal("batched virtual-store link worker dropped result".into())
            })?,
            Self::Workspace(handle) => {
                let coordinated = handle.wait().await?;
                let materialization = coordinated.value;
                Ok(V2LinkTaskResult {
                    materialized: materialization.materialized,
                    freshly_populated: coordinated.performed && materialization.freshly_populated,
                    ms: if coordinated.performed {
                        materialization.ms
                    } else {
                        0
                    },
                    timings: if coordinated.performed {
                        materialization.timings
                    } else {
                        lpm_store::v2::LinkEntryTimings::default()
                    },
                    waits: if coordinated.performed {
                        materialization.waits
                    } else {
                        super::timing::LinkTaskWaits::default()
                    },
                    joined: !coordinated.performed,
                    manifest_identity: lpm_store::v2::WarmManifestIdentity::default(),
                })
            }
        }
    }
}

pub(super) fn spawn_v2_link_task(
    plan: std::sync::Arc<lpm_linker::v2::LinkPlanV2>,
    target: std::sync::Arc<lpm_linker::v2::V2Target>,
    store: std::sync::Arc<lpm_store::v2::Store>,
    semaphore: Arc<Semaphore>,
    workspace_coordinator: Option<
        Arc<workspace_materialization::WorkspaceMaterializationCoordinator>,
    >,
) -> Result<V2LinkHandle, LpmError> {
    if let Some(coordinator) = workspace_coordinator {
        return coordinator
            .dispatch_link(plan, target, store)
            .map(V2LinkHandle::Workspace);
    }
    let span = tracing::debug_span!(target: "lpm_install_timeline", "v2_link_task");
    let dispatched = Instant::now();
    Ok(V2LinkHandle::Task(tokio::spawn(async move {
        tracing::event!(name: "admission_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let _permit = semaphore
            .acquire_owned()
            .await
            .map_err(|_| LpmError::Internal("virtual-store link semaphore closed".into()))?;
        let admitted = Instant::now();
        tracing::event!(name: "admission_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let worker_span = tracing::Span::current();
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        tokio::task::spawn_blocking(move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let work_start = Instant::now();
            let waits = super::timing::LinkTaskWaits {
                permit_ns: super::timing::nanos_between(dispatched, admitted),
                blocking_queue_ns: super::timing::nanos_between(admitted, work_start),
                batch_queue_ns: 0,
            };
            let result = lpm_linker::v2::link_v2_one_with_timings(&plan, &target, &store).map(|(materialized, freshly_populated, timings)| V2LinkTaskResult {
                materialized,
                freshly_populated,
                ms: work_start.elapsed().as_millis(),
                timings,
                waits,
                joined: false,
                manifest_identity: lpm_store::v2::WarmManifestIdentity::default(),
            });
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
            result
        })
        .await
        .map_err(|e| LpmError::Internal(format!("virtual-store link task panicked: {e}")))?
    }.instrument(span))))
}

pub(super) struct CachedLinkJobs<T> {
    jobs: Vec<(usize, Option<std::num::NonZeroU64>, T)>,
}

impl<T> CachedLinkJobs<T> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            jobs: Vec::with_capacity(capacity),
        }
    }

    pub(super) fn push(&mut self, size: Option<std::num::NonZeroU64>, target: T) {
        self.jobs.push((self.jobs.len(), size, target));
    }

    pub(super) fn len(&self) -> usize {
        self.jobs.len()
    }

    fn dispatch<H, E>(&mut self, mut spawn: impl FnMut(T) -> Result<H, E>) -> Result<Vec<H>, E> {
        self.jobs
            .sort_unstable_by_key(|(ordinal, size, _)| (std::cmp::Reverse(*size), *ordinal));
        let mut handles = Vec::with_capacity(self.jobs.len());
        for (ordinal, _, target) in self.jobs.drain(..) {
            handles.push((ordinal, spawn(target)?));
        }
        // Scheduling must not change materialized-result or error-reporting order.
        handles.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        Ok(handles.into_iter().map(|(_, handle)| handle).collect())
    }
}

pub(super) fn spawn_cached_v2_link_tasks(
    jobs: &mut CachedLinkJobs<Arc<lpm_linker::v2::V2Target>>,
    handles: &mut Vec<V2LinkHandle>,
    plan: Option<&Arc<lpm_linker::v2::LinkPlanV2>>,
    store: Option<&Arc<lpm_store::v2::Store>>,
    semaphore: &Arc<Semaphore>,
    workspace_coordinator: &Option<
        Arc<workspace_materialization::WorkspaceMaterializationCoordinator>,
    >,
) -> Result<u64, LpmError> {
    if jobs.jobs.is_empty() {
        return Ok(0);
    }
    let (Some(plan), Some(store)) = (plan, store) else {
        return Err(LpmError::Internal(
            "cached link tasks require a virtual store plan".into(),
        ));
    };
    if jobs.jobs.len() > 1 {
        jobs.jobs
            .sort_unstable_by_key(|(ordinal, size, _)| (std::cmp::Reverse(*size), *ordinal));
        if let Some(coordinator) = workspace_coordinator {
            let total = jobs.jobs.len();
            let mut ordinals = Vec::with_capacity(total);
            let mut targets = Vec::with_capacity(total);
            for (ordinal, size, target) in jobs.jobs.drain(..) {
                ordinals.push(ordinal);
                targets.push((size, target));
            }
            let workspace_handles =
                coordinator.dispatch_links_batched(Arc::clone(plan), targets, Arc::clone(store))?;
            let dispatched = workspace_handles
                .iter()
                .filter(|handle| handle.performed())
                .count();
            let mut ordered: Vec<(usize, V2LinkHandle)> = ordinals
                .into_iter()
                .zip(workspace_handles.into_iter().map(V2LinkHandle::Workspace))
                .collect();
            // Scheduling must not change materialized-result or error-reporting order.
            ordered.sort_unstable_by_key(|(ordinal, _)| *ordinal);
            handles.extend(ordered.into_iter().map(|(_, handle)| handle));
            return Ok(dispatched as u64);
        }
        let total = jobs.jobs.len();
        let mut ordered_receivers = Vec::with_capacity(total);
        let mut work_items = Vec::with_capacity(total);
        for (ordinal, _, target) in jobs.jobs.drain(..) {
            let (tx, rx) = tokio::sync::oneshot::channel();
            ordered_receivers.push((ordinal, V2LinkHandle::Batched(rx)));
            work_items.push((target, tx));
        }
        let work_queue = Arc::new(std::sync::Mutex::new(work_items.into_iter()));
        let worker_count = v2_cached_link_task_concurrency(total).min(total);
        let dispatched_at = Instant::now();
        let worker_span = tracing::Span::current();
        for _ in 0..worker_count {
            let work_queue = Arc::clone(&work_queue);
            let plan = Arc::clone(plan);
            let store = Arc::clone(store);
            let worker_span = worker_span.clone();
            tokio::task::spawn_blocking(move || {
                let _entered = worker_span.enter();
                let worker_started = Instant::now();
                let mut first = true;
                loop {
                    let next = work_queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .next();
                    let Some((target, tx)) = next else {
                        break;
                    };
                    let start = Instant::now();
                    let waits = if std::mem::take(&mut first) {
                        super::timing::LinkTaskWaits {
                            blocking_queue_ns: super::timing::nanos_between(dispatched_at, start),
                            ..super::timing::LinkTaskWaits::default()
                        }
                    } else {
                        super::timing::LinkTaskWaits {
                            batch_queue_ns: super::timing::nanos_between(worker_started, start),
                            ..super::timing::LinkTaskWaits::default()
                        }
                    };
                    let result = lpm_linker::v2::link_v2_one_with_timings(&plan, &target, &store)
                        .map(
                            |(materialized, freshly_populated, timings)| V2LinkTaskResult {
                                materialized,
                                freshly_populated,
                                ms: start.elapsed().as_millis(),
                                timings,
                                waits,
                                joined: false,
                                manifest_identity: lpm_store::v2::WarmManifestIdentity::default(),
                            },
                        );
                    let _ = tx.send(result);
                }
            });
        }
        // Scheduling must not change materialized-result or error-reporting order.
        ordered_receivers.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        handles.extend(ordered_receivers.into_iter().map(|(_, handle)| handle));
        return Ok(total as u64);
    }
    let batch = jobs.dispatch(|target| {
        spawn_v2_link_task(
            Arc::clone(plan),
            target,
            Arc::clone(store),
            Arc::clone(semaphore),
            workspace_coordinator.clone(),
        )
    })?;
    let dispatched = batch.iter().filter(|handle| handle.dispatched()).count();
    handles.extend(batch);
    Ok(dispatched as u64)
}

/// Checks which packages' objects the store can reuse. `checked_pins`
/// gives, by package key, the integrity an object is stored under for a
/// package pinned by one that names no object, and the hit is then found
/// under that.
#[cfg(test)]
pub(super) async fn prevalidate_v2_reusable_objects(
    packages: &[InstallPackage],
    checked_pins: &HashMap<String, String>,
    store_v2: Arc<lpm_store::v2::Store>,
) -> Result<V2ReusablePrevalidation, LpmError> {
    prevalidate_v2_reusable_objects_with_fresh(packages, checked_pins, store_v2, None).await
}

pub(super) async fn prevalidate_v2_reusable_objects_with_fresh(
    packages: &[InstallPackage],
    checked_pins: &HashMap<String, String>,
    store_v2: Arc<lpm_store::v2::Store>,
    fetch_coord: Option<&super::FetchCoordinator>,
) -> Result<V2ReusablePrevalidation, LpmError> {
    let candidates: Vec<&str> = packages
        .iter()
        .filter(|package| {
            !matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Directory { .. }) | Ok(lpm_lockfile::Source::Link { .. })
            )
        })
        .filter_map(|package| {
            let pin = package.integrity.as_deref()?;
            let sri = checked_pins
                .get(&install_pkg_key(package))
                .map_or(pin, String::as_str);
            // Multi-hash SRIs or tokens with `?options` never directly name an
            // `objects/<algo>-<hex>` directory — they can only hit via `checked_pins`.
            let mut scratch = [0u8; 64];
            lpm_common::integrity::Integrity::decode_into(sri, &mut scratch).map(|_| sri)
        })
        .collect();

    if candidates.is_empty() {
        return Ok(V2ReusablePrevalidation::empty());
    }

    let workspace_coordinator = workspace_materialization::current();
    if let Some(coordinator) = workspace_coordinator {
        let snapshot = coordinator
            .validate_objects_with_fresh(&candidates, store_v2, fetch_coord)
            .await?;
        return Ok(V2ReusablePrevalidation {
            candidate_count: snapshot.performed_count,
            hit_count: snapshot.performed_hit_count,
            concurrency: snapshot.concurrency,
            validation_timings: snapshot.timings,
            hits: V2ReusableObjects::Workspace(Box::new(snapshot)),
        });
    }

    let mut hits = HashMap::with_capacity(candidates.len());
    let unique_candidates: Vec<String> = {
        let mut seen = HashSet::with_capacity(candidates.len());
        let mut unique = Vec::with_capacity(candidates.len());
        for sri in candidates {
            if seen.insert(sri) {
                if let Some(reusable) =
                    fetch_coord.and_then(|coord| coord.get_fresh_v2_object(&store_v2, sri))
                {
                    hits.insert(sri.to_owned(), reusable);
                } else {
                    unique.push(sri.to_owned());
                }
            }
        }
        unique
    };
    let candidate_count = unique_candidates.len() + hits.len();
    if unique_candidates.is_empty() {
        let hit_count = hits.len();
        return Ok(V2ReusablePrevalidation {
            candidate_count,
            hit_count,
            concurrency: 0,
            validation_timings: V2ReusableValidationTimings::default(),
            hits: V2ReusableObjects::Local(hits),
        });
    }
    let validation_batch =
        store_v2.reusable_object_validation_batch_with_expected_lookups(unique_candidates.len());
    let mut validation_timings = V2ReusableValidationTimings::default();

    // Under V2 Source policy each warm check is a single stat + tiny sidecar read (~10 µs),
    // so fanning out up to 16 blocking threads adds thread/arena RSS for no wall gain.
    // V3 file-CAS stores validate blob files, and cold legacy migrations/backfills take
    // longer, so we keep V3 parallel and spill to parallel if inline validation exceeds 10 ms.
    let inline_source_check = store_v2.object_integrity_policy()
        == lpm_store::v2::ObjectIntegrityPolicy::Source
        && store_v2.supports_streamed_object_ingest()
        && unique_candidates.len() <= 512;
    let mut concurrency = if inline_source_check {
        1
    } else {
        v2_cache_check_concurrency(unique_candidates.len())
    };

    let remaining_candidates = if inline_source_check {
        const INLINE_SLOW_CHECK_THRESHOLD_MS: u128 = 10;
        let store_v2 = Arc::clone(&store_v2);
        let validation_batch = validation_batch.clone();
        let (batch_results, overflow) = tokio::task::spawn_blocking(move || {
            let inline_started = std::time::Instant::now();
            let mut batch_results = Vec::with_capacity(unique_candidates.len());
            let mut iter = unique_candidates.into_iter();
            while let Some(sri) = iter.next() {
                let (hit, timings) =
                    store_v2.reusable_object_with_timings_in_batch(&sri, &validation_batch)?;
                let slow = inline_started.elapsed().as_millis() >= INLINE_SLOW_CHECK_THRESHOLD_MS;
                batch_results.push((sri, hit, timings));
                if slow {
                    let overflow: Vec<String> = iter.collect();
                    return Ok::<_, LpmError>((batch_results, overflow));
                }
            }
            Ok::<_, LpmError>((batch_results, Vec::new()))
        })
        .await
        .map_err(|error| {
            LpmError::Internal(format!("virtual-store cache check task panicked: {error}"))
        })??;
        for (sri, hit, timings) in batch_results {
            validation_timings.record(timings, hit.is_some());
            if let Some(hit) = hit {
                hits.insert(sri, hit);
            }
        }
        overflow
    } else {
        unique_candidates
    };

    if !remaining_candidates.is_empty() {
        concurrency = v2_cache_check_concurrency(remaining_candidates.len());
        let worker_count = concurrency.min(remaining_candidates.len());
        let remaining_candidates = Arc::new(remaining_candidates);
        let next_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let remaining_candidates = Arc::clone(&remaining_candidates);
            let next_idx = Arc::clone(&next_idx);
            let cancel = Arc::clone(&cancel);
            let store_v2 = Arc::clone(&store_v2);
            let validation_batch = validation_batch.clone();
            workers.push(tokio::task::spawn_blocking(move || {
                let mut local = Vec::new();
                loop {
                    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(sri) = remaining_candidates.get(idx) else {
                        break;
                    };
                    match store_v2.reusable_object_with_timings_in_batch(sri, &validation_batch) {
                        Ok((hit, timings)) => local.push((sri.clone(), hit, timings)),
                        Err(error) => {
                            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                            return Err(error);
                        }
                    }
                }
                Ok::<_, LpmError>(local)
            }));
        }
        for worker in workers {
            let batch = worker.await.map_err(|error| {
                LpmError::Internal(format!("virtual-store cache check task panicked: {error}"))
            })??;
            for (sri, hit, timings) in batch {
                validation_timings.record(timings, hit.is_some());
                if let Some(hit) = hit {
                    hits.insert(sri, hit);
                }
            }
        }
    }
    let hit_count = hits.len();
    Ok(V2ReusablePrevalidation {
        hits: V2ReusableObjects::Local(hits),
        candidate_count,
        hit_count,
        concurrency,
        validation_timings,
    })
}

#[cfg(test)]
mod cached_link_tests {
    use super::{CachedLinkJobs, v2_cached_link_task_concurrency, v2_link_task_concurrency};
    use std::num::NonZeroU64;

    #[test]
    fn fully_cached_link_width_keeps_explicit_overrides() {
        let _env = crate::test_env::ScopedEnv::set([("LPM_V2_LINK_TASKS", "9".into())]);
        assert_eq!(v2_cached_link_task_concurrency(100), 9);
        assert_eq!(v2_cached_link_task_concurrency(2), 2);
        assert_eq!(v2_link_task_concurrency(100), 9);
    }

    #[test]
    fn fully_cached_link_width_bounds_macos_metadata_contention() {
        let _env = crate::test_env::ScopedEnv::update([("LPM_V2_LINK_TASKS", None)]);
        let width_100 = v2_cached_link_task_concurrency(100);
        assert!(width_100 >= 1);
        #[cfg(target_os = "macos")]
        assert!(
            (2..=4).contains(&width_100),
            "macOS cached link concurrency must stay within 2..=4, got {width_100}"
        );
        #[cfg(not(target_os = "macos"))]
        assert!(
            (1..=8).contains(&width_100),
            "Linux/Windows cached link concurrency must stay within 1..=8, got {width_100}"
        );
        assert_eq!(v2_cached_link_task_concurrency(1), 1);
        assert_eq!(v2_cached_link_task_concurrency(0), 1);
    }

    #[test]
    fn large_cached_entries_are_submitted_first_without_reordering_results() {
        let mut jobs = CachedLinkJobs::new(5);
        for (size, target) in [
            (None, "unknown-a"),
            (Some(2), "small"),
            (Some(9), "large-a"),
            (Some(9), "large-b"),
            (None, "unknown-b"),
        ] {
            jobs.push(size.and_then(NonZeroU64::new), target);
        }
        let mut started = Vec::new();
        let results = jobs
            .dispatch::<_, ()>(|target| {
                started.push(target);
                Ok(format!("result:{target}"))
            })
            .unwrap();
        assert_eq!(
            started,
            ["large-a", "large-b", "small", "unknown-a", "unknown-b"]
        );
        assert_eq!(
            results,
            [
                "result:unknown-a",
                "result:small",
                "result:large-a",
                "result:large-b",
                "result:unknown-b"
            ]
        );
        assert!(jobs.jobs.is_empty());
    }

    #[test]
    fn cached_dispatch_failure_keeps_the_failing_target_identity() {
        let mut jobs = CachedLinkJobs::new(2);
        jobs.push(NonZeroU64::new(1), "small");
        jobs.push(NonZeroU64::new(9), "large");
        let result = jobs.dispatch::<(), _>(Err);
        assert_eq!(result, Err("large"));
        assert!(jobs.jobs.is_empty());
    }

    #[test]
    fn separate_cached_batches_preserve_their_result_order() {
        let mut jobs = CachedLinkJobs::new(2);
        let mut results = Vec::new();
        for batch in [[(1, "a"), (9, "b")], [(2, "c"), (8, "d")]] {
            for (size, target) in batch {
                jobs.push(NonZeroU64::new(size), target);
            }
            results.extend(jobs.dispatch::<_, ()>(Ok).unwrap());
        }
        assert_eq!(results, ["a", "b", "c", "d"]);
    }
}
