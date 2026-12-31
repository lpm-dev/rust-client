use super::*;
use tracing::Instrument as _;

const ENV_FETCH_OVERLAP: &str = "LPM_FETCH_OVERLAP";
const ENV_FETCH_OVERLAP_MIN_SELECTED: &str = "LPM_FETCH_OVERLAP_MIN_SELECTED";
const DEFAULT_FETCH_OVERLAP_MIN_SELECTED: usize = 16;
const FETCH_OVERLAP_QUEUE_MULTIPLIER: usize = 4;

fn fetch_overlap_queue_capacity(download_concurrency: usize) -> usize {
    download_concurrency
        .max(1)
        .saturating_mul(FETCH_OVERLAP_QUEUE_MULTIPLIER)
}

pub(super) fn selected_package_channel(
    fetch_semaphore: &Semaphore,
) -> (
    tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
) {
    tokio::sync::mpsc::channel(fetch_overlap_queue_capacity(
        fetch_semaphore.available_permits(),
    ))
}

#[derive(Debug, Clone)]
pub(super) struct FetchOverlapOutcome {
    pub(super) key: String,
    pub(super) package_display: String,
    pub(super) computed_sri: Option<String>,
    pub(super) timings: Option<TaskTimings>,
    pub(super) final_url: Option<String>,
}

#[derive(Debug)]
enum FetchOverlapTaskStatus {
    Completed(Box<FetchOverlapOutcome>),
    CacheHit,
    SkippedPlatform,
    Failed,
}

struct WorkspaceFetchRequestContext {
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
}

struct WorkspaceFetchPool {
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    fetch_extract_limiter: FetchExtractLimiter,
}

impl WorkspaceFetchPool {
    fn from_context(context: &WorkspaceFetchRequestContext) -> Self {
        Self {
            store: context.store.clone(),
            store_v2_handle: context.store_v2_handle.clone(),
            fetch_semaphore: context.fetch_semaphore.clone(),
            fetch_coord: context.fetch_coord.clone(),
            fetch_extract_limiter: context.fetch_extract_limiter.clone(),
        }
    }
}

struct WorkspaceFetchCompletion {
    status: Arc<FetchOverlapTaskStatus>,
    dispatched: bool,
}

struct WorkspaceFetchSubscriber {
    tx: tokio::sync::oneshot::Sender<WorkspaceFetchCompletion>,
    dispatched: bool,
}

enum WorkspaceFetchState {
    Running(Vec<WorkspaceFetchSubscriber>),
    Complete(Arc<FetchOverlapTaskStatus>),
}

struct WorkspaceFetchRequest {
    timeline: tracing::Span,
    target_platform: lpm_common::platform::TargetPlatform,
    package: InstallPackage,
    context: Arc<WorkspaceFetchRequestContext>,
    completion: tokio::sync::oneshot::Sender<WorkspaceFetchCompletion>,
}

pub(super) struct WorkspaceFetchOverlapHub {
    tx: tokio::sync::mpsc::Sender<WorkspaceFetchRequest>,
}

impl WorkspaceFetchOverlapHub {
    pub(super) fn new(download_concurrency: usize) -> Self {
        let capacity = fetch_overlap_queue_capacity(download_concurrency);
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        tokio::spawn(run_workspace_fetch_overlap_hub(rx, capacity));
        Self { tx }
    }

    async fn dispatch(
        &self,
        package: InstallPackage,
        context: Arc<WorkspaceFetchRequestContext>,
    ) -> tokio::sync::oneshot::Receiver<WorkspaceFetchCompletion> {
        let (completion, rx) = tokio::sync::oneshot::channel();
        let request = WorkspaceFetchRequest {
            timeline: tracing::debug_span!(target: "lpm_install_timeline", "workspace_fetch_task"),
            target_platform: lpm_common::platform::TargetPlatform::effective(),
            package,
            context,
            completion,
        };
        if let Err(error) = self.tx.send(request).await {
            let request = error.0;
            let _ = request.completion.send(WorkspaceFetchCompletion {
                status: Arc::new(FetchOverlapTaskStatus::Failed),
                dispatched: false,
            });
        }
        rx
    }
}

struct PendingWorkspaceFetchPayload {
    identity: String,
    target_platform: lpm_common::platform::TargetPlatform,
    package: InstallPackage,
    context: Arc<WorkspaceFetchRequestContext>,
    timeline: tracing::Span,
}

struct PendingWorkspaceFetch {
    seq: u64,
    unpacked_size: u64,
    payload: Box<PendingWorkspaceFetchPayload>,
}

impl PendingWorkspaceFetch {
    fn priority_key(&self) -> (u64, std::cmp::Reverse<u64>) {
        (self.unpacked_size, std::cmp::Reverse(self.seq))
    }
}

impl PartialEq for PendingWorkspaceFetch {
    fn eq(&self, other: &Self) -> bool {
        self.priority_key() == other.priority_key()
    }
}

impl Eq for PendingWorkspaceFetch {}

impl PartialOrd for PendingWorkspaceFetch {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PendingWorkspaceFetch {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority_key().cmp(&other.priority_key())
    }
}

async fn run_workspace_fetch_overlap_hub(
    mut rx: tokio::sync::mpsc::Receiver<WorkspaceFetchRequest>,
    task_limit: usize,
) {
    let mut pool = None;
    let mut states: HashMap<String, WorkspaceFetchState> = HashMap::new();
    let mut pending: std::collections::BinaryHeap<PendingWorkspaceFetch> =
        std::collections::BinaryHeap::new();
    let mut next_seq: u64 = 0;
    let mut tasks = tokio::task::JoinSet::new();
    let mut identities_by_task = HashMap::new();
    let streaming_lane = Arc::new(super::fetch::V2StreamingLane::default());

    let spawn_one =
        |item: PendingWorkspaceFetch,
         pool: &mut Option<WorkspaceFetchPool>,
         tasks: &mut tokio::task::JoinSet<FetchOverlapTaskStatus>,
         identities_by_task: &mut HashMap<tokio::task::Id, String>| {
            let PendingWorkspaceFetchPayload {
                identity,
                target_platform,
                package,
                context,
                timeline,
            } = *item.payload;
            let shared_pool =
                pool.get_or_insert_with(|| WorkspaceFetchPool::from_context(&context));
            let rolling_min_bytes = streaming_lane.rolling_min_bytes();
            let qualifies_for_streaming = super::resolve::is_streaming_candidate(&package)
                && package
                    .unpacked_size
                    .is_some_and(|size| size.get() >= rolling_min_bytes);
            let package_streaming_lane =
                qualifies_for_streaming.then(|| Arc::clone(&streaming_lane));
            let abort_handle = tasks.spawn(
                lpm_common::platform::scope_target_platform(
                    target_platform,
                    fetch_selected_package(
                        package,
                        package_streaming_lane,
                        context.client.clone(),
                        context.route_table.clone(),
                        shared_pool.store.clone(),
                        shared_pool.store_v2_handle.clone(),
                        shared_pool.fetch_semaphore.clone(),
                        shared_pool.fetch_coord.clone(),
                        context.project_dir.clone(),
                        context.gate_stats.clone(),
                        shared_pool.fetch_extract_limiter.clone(),
                        context.install_accounting,
                        context.streaming_fetch,
                        context.artifact_selection,
                        None,
                    ),
                )
                .instrument(timeline),
            );
            identities_by_task.insert(abort_handle.id(), identity);
        };

    loop {
        while tasks.len() < task_limit
            && let Some(item) = pending.pop()
        {
            spawn_one(item, &mut pool, &mut tasks, &mut identities_by_task);
        }
        tokio::select! {
            request = rx.recv() => {
                let Some(request) = request else {
                    break;
                };
                let identity = workspace_fetch_identity(&request.package);
                match states.get_mut(&identity) {
                    Some(WorkspaceFetchState::Running(subscribers)) => {
                        subscribers.push(WorkspaceFetchSubscriber {
                            tx: request.completion,
                            dispatched: false,
                        });
                    }
                    Some(WorkspaceFetchState::Complete(status)) => {
                        let _ = request.completion.send(WorkspaceFetchCompletion {
                            status: Arc::clone(status),
                            dispatched: false,
                        });
                    }
                    None => {
                        states.insert(
                            identity.clone(),
                            WorkspaceFetchState::Running(vec![WorkspaceFetchSubscriber {
                                tx: request.completion,
                                dispatched: true,
                            }]),
                        );
                        let unpacked_size = request.package.unpacked_size.map_or(0, |s| s.get());
                        let seq = next_seq;
                        next_seq = next_seq.wrapping_add(1);
                        let item = PendingWorkspaceFetch {
                            seq,
                            unpacked_size,
                            payload: Box::new(PendingWorkspaceFetchPayload {
                                identity,
                                target_platform: request.target_platform,
                                package: request.package,
                                context: request.context,
                                timeline: request.timeline,
                            }),
                        };
                        if tasks.len() < task_limit {
                            spawn_one(item, &mut pool, &mut tasks, &mut identities_by_task);
                        } else {
                            pending.push(item);
                        }
                    }
                }
            }
            joined = tasks.join_next_with_id(), if !tasks.is_empty() => {
                match joined {
                    Some(Ok((id, status))) => {
                        if let Some(identity) = identities_by_task.remove(&id) {
                            finish_workspace_fetch(&mut states, identity, Arc::new(status));
                        }
                    }
                    Some(Err(error)) => {
                        if let Some(identity) = identities_by_task.remove(&error.id()) {
                            finish_workspace_fetch(
                                &mut states,
                                identity,
                                Arc::new(FetchOverlapTaskStatus::Failed),
                            );
                        }
                    }
                    None => {}
                }
            }
        }
    }

    tasks.abort_all();
    let failed = Arc::new(FetchOverlapTaskStatus::Failed);
    for state in states.into_values() {
        if let WorkspaceFetchState::Running(subscribers) = state {
            for subscriber in subscribers {
                let _ = subscriber.tx.send(WorkspaceFetchCompletion {
                    status: Arc::clone(&failed),
                    dispatched: subscriber.dispatched,
                });
            }
        }
    }
}

fn finish_workspace_fetch(
    states: &mut HashMap<String, WorkspaceFetchState>,
    identity: String,
    status: Arc<FetchOverlapTaskStatus>,
) {
    let Some(WorkspaceFetchState::Running(subscribers)) =
        states.insert(identity, WorkspaceFetchState::Complete(Arc::clone(&status)))
    else {
        return;
    };
    for subscriber in subscribers {
        let _ = subscriber.tx.send(WorkspaceFetchCompletion {
            status: Arc::clone(&status),
            dispatched: subscriber.dispatched,
        });
    }
}

fn workspace_fetch_identity(package: &InstallPackage) -> String {
    let mut identity = install_pkg_key(package);
    identity.push('\0');
    match package.integrity.as_deref() {
        Some(integrity) => {
            identity.push('1');
            identity.push_str(integrity);
        }
        None => identity.push('0'),
    }
    identity.push('\0');
    match package.tarball_url.as_deref() {
        Some(url) => {
            identity.push('1');
            identity.push_str(url);
        }
        None => identity.push('0'),
    }
    identity
}

pub(super) struct FetchOverlapDrain {
    pub(super) outcomes: Vec<FetchOverlapOutcome>,
    pub(super) stats: FetchOverlapStats,
}

pub(super) struct FetchOverlapJoin {
    handle: Option<tokio::task::JoinHandle<FetchOverlapDrain>>,
    workspace_shared: bool,
}

struct BufferedSelectedPackage {
    event: lpm_resolver::SelectedPackageEvent,
    selected_at: Instant,
}

impl FetchOverlapJoin {
    pub(super) fn workspace_shared(&self) -> bool {
        self.workspace_shared
    }

    pub(super) async fn drain(mut self) -> Result<FetchOverlapDrain, LpmError> {
        let start = Instant::now();
        let handle = self.handle.as_mut().ok_or_else(|| {
            LpmError::Internal("fetch overlap dispatcher was already drained".into())
        })?;
        let mut drain = handle
            .await
            .map_err(|e| LpmError::Internal(format!("fetch overlap dispatcher panicked: {e}")))?;
        drain.stats.drain_ms = start.elapsed().as_millis();
        Ok(drain)
    }
}

impl Drop for FetchOverlapJoin {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

pub(super) fn fetch_overlap_enabled(fusion_enabled: bool, force: bool, omit_dev: bool) -> bool {
    fetch_overlap_enabled_from_value(
        fusion_enabled,
        force,
        omit_dev,
        std::env::var(ENV_FETCH_OVERLAP).ok().as_deref(),
    )
}

fn fetch_overlap_enabled_from_value(
    fusion_enabled: bool,
    force: bool,
    omit_dev: bool,
    raw: Option<&str>,
) -> bool {
    fusion_enabled
        && !force
        && !omit_dev
        && raw.is_none_or(|value| parse_bool_env_value(value, true))
}

/// Whether a lockfile install may download packages before its fetch phase.
pub(super) fn lockfile_fetch_overlap_enabled(force: bool) -> bool {
    !force
        && std::env::var(ENV_FETCH_OVERLAP)
            .ok()
            .as_deref()
            .is_none_or(|value| parse_bool_env_value(value, true))
}

pub(super) fn fetch_overlap_min_selected() -> usize {
    std::env::var(ENV_FETCH_OVERLAP_MIN_SELECTED)
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(DEFAULT_FETCH_OVERLAP_MIN_SELECTED)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_fetch_overlap_dispatcher(
    mut rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    omit_optional: bool,
    streaming_fetch: bool,
    streaming_lane: Option<Arc<super::fetch::V2StreamingLane>>,
    min_selected: usize,
) -> FetchOverlapJoin {
    let mut streaming_lane = streaming_lane;
    let artifact_selection = ArtifactSelection::fresh_for_project_dir(&project_dir);
    let task = async move {
        let mut seen = HashSet::new();
        let mut buffered = Vec::new();
        let mut tasks = tokio::task::JoinSet::new();
        let mut outcomes = Vec::new();
        let mut stats = FetchOverlapStats::default();
        let mut dispatching = min_selected <= 1;
        let task_limit = fetch_overlap_queue_capacity(fetch_semaphore.available_permits())
            .max(min_selected.max(1));

        loop {
            tokio::select! {
                event = rx.recv(), if tasks.len() < task_limit => {
                    let Some(event) = event else {
                        break;
                    };
                    stats.selected_count = stats.selected_count.saturating_add(1);
                    if !dispatching {
                        buffered.push(BufferedSelectedPackage {
                            event,
                            selected_at: Instant::now(),
                        });
                        stats.record_buffered_event();
                        if stats.selected_count as usize >= min_selected {
                            dispatching = true;
                            if let Some(lane) = streaming_lane.as_ref()
                                && let Some((largest_idx, _)) = buffered
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(index, entry)| {
                                        let size = entry.event.unpacked_size?.get();
                                        (size >= lane.rolling_min_bytes()
                                            && entry.event.integrity.is_some())
                                            .then_some((index, size))
                                    })
                                    .max_by_key(|&(_, size)| size)
                            {
                                let largest = buffered.remove(largest_idx);
                                buffered.insert(0, largest);
                            }
                            for buffered_event in buffered.drain(..) {
                                stats.record_buffered_dispatch(
                                    buffered_event.selected_at.elapsed().as_millis(),
                                );
                                dispatch_selected_event(
                                    buffered_event.event,
                                    &mut streaming_lane,
                                    &route_table,
                                    &client,
                                    &store,
                                    &store_v2_handle,
                                    &fetch_semaphore,
                                    &fetch_coord,
                                    &project_dir,
                                    &gate_stats,
                                    &fetch_extract_limiter,
                                    install_accounting,
                                    dependency_engine_policy.as_ref(),
                                    omit_optional,
                                    streaming_fetch,
                                    artifact_selection,
                                    &mut seen,
                                    &mut tasks,
                                    &mut stats,
                                );
                            }
                        }
                        continue;
                    }
                    dispatch_selected_event(
                        event,
                        &mut streaming_lane,
                        &route_table,
                        &client,
                        &store,
                        &store_v2_handle,
                        &fetch_semaphore,
                        &fetch_coord,
                        &project_dir,
                        &gate_stats,
                        &fetch_extract_limiter,
                        install_accounting,
                        dependency_engine_policy.as_ref(),
                        omit_optional,
                        streaming_fetch,
                        artifact_selection,
                        &mut seen,
                        &mut tasks,
                        &mut stats,
                    );
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    record_overlap_task(joined, &mut stats, &mut outcomes);
                }
            }
        }

        while let Some(joined) = tasks.join_next().await {
            record_overlap_task(Some(joined), &mut stats, &mut outcomes);
        }

        FetchOverlapDrain { outcomes, stats }
    };
    let target_platform = lpm_common::platform::TargetPlatform::effective();
    let handle = tokio::spawn(
        lpm_common::platform::scope_target_platform(target_platform, task).instrument(
            tracing::debug_span!(target: "lpm_install_timeline", "selected_fetch_dispatch"),
        ),
    );

    FetchOverlapJoin {
        handle: Some(handle),
        workspace_shared: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_workspace_fetch_overlap_dispatcher(
    hub: Arc<WorkspaceFetchOverlapHub>,
    mut rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    omit_optional: bool,
    streaming_fetch: bool,
) -> FetchOverlapJoin {
    let artifact_selection = ArtifactSelection::fresh_for_project_dir(&project_dir);
    let context = Arc::new(WorkspaceFetchRequestContext {
        client,
        route_table,
        store,
        store_v2_handle,
        fetch_semaphore,
        fetch_coord,
        project_dir,
        gate_stats,
        fetch_extract_limiter,
        install_accounting,
        streaming_fetch,
        artifact_selection,
    });
    let task = async move {
        let mut seen = HashSet::new();
        let mut completions = tokio::task::JoinSet::new();
        let mut outcomes = Vec::new();
        let mut stats = FetchOverlapStats::default();
        let mut rx_open = true;

        loop {
            if !rx_open && completions.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                joined = completions.join_next(), if !completions.is_empty() => {
                    match joined {
                        Some(Ok(Ok(completion))) => {
                            record_workspace_fetch_completion(
                                completion,
                                &mut stats,
                                &mut outcomes,
                            );
                        }
                        Some(_) => {
                            stats.failed_count = stats.failed_count.saturating_add(1);
                        }
                        None => {}
                    }
                }
                received = rx.recv(), if rx_open => {
                    let Some(event) = received else {
                        rx_open = false;
                        continue;
                    };
                    stats.selected_count = stats.selected_count.saturating_add(1);
                    let package = install_package_from_selected_event(
                        event,
                        &context.route_table,
                        &context.client,
                    );
                    if package.optional
                        && (omit_optional
                            || package.integrity.is_none()
                            || dependency_engine_policy.skips_optional_mismatches())
                    {
                        stats.skipped_optional_count =
                            stats.skipped_optional_count.saturating_add(1);
                        continue;
                    }
                    if !dependency_engine_policy
                        .allows_dependency_materialization_on_runtime(package.node_engine.as_deref())
                    {
                        stats.skipped_engine_count = stats.skipped_engine_count.saturating_add(1);
                        continue;
                    }
                    if !package_platform_compatible(&package) {
                        stats.skipped_platform_count =
                            stats.skipped_platform_count.saturating_add(1);
                        continue;
                    }
                    let identity = workspace_fetch_identity(&package);
                    if seen.insert(identity) {
                        let rx_completion = hub.dispatch(package, Arc::clone(&context)).await;
                        completions.spawn(rx_completion);
                    }
                }
            }
        }

        FetchOverlapDrain { outcomes, stats }
    };
    let target_platform = lpm_common::platform::TargetPlatform::effective();
    let handle = tokio::spawn(
        lpm_common::platform::scope_target_platform(target_platform, task).instrument(
            tracing::debug_span!(target: "lpm_install_timeline", "workspace_fetch_dispatch"),
        ),
    );

    FetchOverlapJoin {
        handle: Some(handle),
        workspace_shared: true,
    }
}

fn record_workspace_fetch_completion(
    completion: WorkspaceFetchCompletion,
    stats: &mut FetchOverlapStats,
    outcomes: &mut Vec<FetchOverlapOutcome>,
) {
    if completion.dispatched {
        stats.dispatched_count = stats.dispatched_count.saturating_add(1);
    }
    match completion.status.as_ref() {
        FetchOverlapTaskStatus::Completed(outcome) => {
            if completion.dispatched {
                stats.completed_count = stats.completed_count.saturating_add(1);
                if let Some(timings) = outcome.timings {
                    stats.record_task(timings);
                }
            }
            outcomes.push((**outcome).clone());
        }
        FetchOverlapTaskStatus::CacheHit => {
            if completion.dispatched {
                stats.cache_hit_count = stats.cache_hit_count.saturating_add(1);
            }
        }
        FetchOverlapTaskStatus::SkippedPlatform => {
            if completion.dispatched {
                stats.skipped_platform_count = stats.skipped_platform_count.saturating_add(1);
            }
        }
        FetchOverlapTaskStatus::Failed => {
            if completion.dispatched {
                stats.failed_count = stats.failed_count.saturating_add(1);
            }
        }
    }
}

/// Whether the virtual store holds `package`'s object, under the package's
/// integrity or the one a fetch that checked it recorded for it. The fetch
/// phase validates stored objects before reuse, so the overlap leaves them
/// to it.
fn object_already_stored(
    package: &InstallPackage,
    store_v2: Option<&lpm_store::v2::Store>,
) -> bool {
    let (Some(store_v2), Some(integrity)) = (store_v2, package.integrity.as_deref()) else {
        return false;
    };
    let checked = store_v2.checked_pin(&package.name, &package.version, integrity);
    store_v2.has_object_or_adopted_for_package(
        checked.as_deref().unwrap_or(integrity),
        &package.name,
        &package.version,
    )
}

/// How a prefetch uses the streaming lane.
#[derive(Debug, PartialEq, Eq)]
struct PrefetchStreaming {
    /// The install's largest downloads that the prefetch carries.
    streamed: Vec<String>,
    /// Others past the rolling floor may stream too.
    rolling: bool,
    /// Others past the rolling floor are left to the fetch phase, which can
    /// still stream them, instead of being spooled now: one of the install's
    /// largest downloads outside the prefetch needs the streaming slot.
    defer_rolling: bool,
}

/// How a prefetch of `packages` streams. With `ranking`, every package the
/// install downloads, the prefetch may carry only some of them; it streams the
/// install's largest downloads it carries, and keeps clear of the slot one of
/// them outside it needs after the Node probe. Without, it ranks its own.
fn prefetch_streaming(
    packages: &[InstallPackage],
    ranking: Option<&[InstallPackage]>,
    max_streams: usize,
) -> PrefetchStreaming {
    let max_streams = max_streams.max(1);
    let largest = |candidates: &[InstallPackage]| {
        let mut ranked: Vec<&InstallPackage> = candidates
            .iter()
            .filter(|package| {
                package_platform_compatible(package)
                    && super::resolve::is_streaming_candidate(package)
            })
            .collect();
        ranked.sort_by(|a, b| super::resolve::streaming_candidate_order(a, b));
        let mut keys = Vec::with_capacity(max_streams);
        for package in ranked {
            if keys.len() == max_streams {
                break;
            }
            // Peer instances of one tarball share its fetch, and past the
            // first, only downloads the fetch phase would stream count.
            if !keys.is_empty()
                && !package.unpacked_size.is_some_and(|size| {
                    size.get() >= super::resolve::SECONDARY_STREAMING_CANDIDATE_MIN_BYTES
                })
            {
                break;
            }
            let key = install_pkg_key(package);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        keys
    };
    let Some(ranking) = ranking else {
        return PrefetchStreaming {
            streamed: largest(packages),
            rolling: true,
            defer_rolling: false,
        };
    };
    let carried: HashSet<String> = packages.iter().map(install_pkg_key).collect();
    let (streamed, outside): (Vec<String>, Vec<String>) = largest(ranking)
        .into_iter()
        .partition(|key| carried.contains(key));
    PrefetchStreaming {
        streamed,
        rolling: outside.is_empty(),
        defer_rolling: !outside.is_empty(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_fetch_overlap_for_packages(
    packages: Vec<InstallPackage>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
    streaming_lane: Option<Arc<super::fetch::V2StreamingLane>>,
    streaming_ranking: Option<&[InstallPackage]>,
) -> FetchOverlapJoin {
    spawn_fetch_overlap_for_packages_with_fused_specs(
        packages,
        client,
        route_table,
        store,
        store_v2_handle,
        fetch_semaphore,
        fetch_coord,
        project_dir,
        gate_stats,
        fetch_extract_limiter,
        install_accounting,
        streaming_fetch,
        artifact_selection,
        streaming_lane,
        streaming_ranking,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_fetch_overlap_for_packages_with_fused_specs(
    packages: Vec<InstallPackage>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
    streaming_lane: Option<Arc<super::fetch::V2StreamingLane>>,
    streaming_ranking: Option<&[InstallPackage]>,
    fused_specs: Option<tokio::task::JoinHandle<HashMap<String, lpm_store::v2::FusedLinkSpec>>>,
) -> FetchOverlapJoin {
    let mut packages = packages;
    super::resolve::prioritize_fetch_schedule(&mut packages);
    let (streamed_keys, rolling_streams, defer_rolling): (HashSet<String>, bool, bool) =
        if let Some(lane) = streaming_lane.as_ref() {
            let streaming = prefetch_streaming(&packages, streaming_ranking, lane.capacity());
            for key in streaming.streamed.iter().rev() {
                super::resolve::promote_fetch_candidate(&mut packages, key);
            }
            (
                streaming.streamed.into_iter().collect(),
                streaming.rolling,
                streaming.defer_rolling,
            )
        } else {
            (HashSet::new(), false, false)
        };
    let task = async move {
        let fused_specs = match fused_specs {
            Some(handle) => handle.await.ok().filter(|specs| !specs.is_empty()),
            None => None,
        };
        let mut seen = HashSet::with_capacity(packages.len());
        let mut tasks = tokio::task::JoinSet::new();
        let mut outcomes = Vec::new();
        let mut stats = FetchOverlapStats::default();
        let task_limit = fetch_overlap_queue_capacity(fetch_semaphore.available_permits());

        for package in packages {
            stats.selected_count = stats.selected_count.saturating_add(1);
            if !package_platform_compatible(&package) {
                stats.skipped_platform_count = stats.skipped_platform_count.saturating_add(1);
                continue;
            }
            if !admit(
                &package,
                artifact_selection,
                &mut seen,
                &route_table,
                &client,
                store_v2_handle.as_deref(),
                &mut stats,
            ) {
                continue;
            }
            let rolling_min_bytes = streaming_lane.as_deref().map_or(
                super::fetch::STREAMING_V2_ROLLING_MIN_BYTES,
                super::fetch::V2StreamingLane::rolling_min_bytes,
            );
            let streamed = streamed_keys.contains(&install_pkg_key(&package));
            let past_rolling_floor = super::resolve::is_streaming_candidate(&package)
                && package
                    .unpacked_size
                    .is_some_and(|size| size.get() >= rolling_min_bytes);
            if defer_rolling && past_rolling_floor && !streamed {
                stats.deferred_streaming_count = stats.deferred_streaming_count.saturating_add(1);
                continue;
            }
            let qualifies_for_streaming = streamed || (rolling_streams && past_rolling_floor);
            let package_lane = qualifies_for_streaming
                .then(|| streaming_lane.clone())
                .flatten();
            if tasks.len() >= task_limit {
                let joined = tasks.join_next().await;
                record_overlap_task(joined, &mut stats, &mut outcomes);
            }
            let fused_spec = package
                .integrity
                .as_deref()
                .and_then(|sri| fused_specs.as_ref()?.get(sri).cloned());
            dispatch_install_package(
                package,
                package_lane,
                &route_table,
                &client,
                &store,
                &store_v2_handle,
                &fetch_semaphore,
                &fetch_coord,
                &project_dir,
                &gate_stats,
                &fetch_extract_limiter,
                install_accounting,
                streaming_fetch,
                artifact_selection,
                fused_spec,
                &mut tasks,
                &mut stats,
            );
        }

        while let Some(joined) = tasks.join_next().await {
            record_overlap_task(Some(joined), &mut stats, &mut outcomes);
        }

        FetchOverlapDrain { outcomes, stats }
    };
    let target_platform = lpm_common::platform::TargetPlatform::effective();
    let handle = tokio::spawn(
        lpm_common::platform::scope_target_platform(target_platform, task).instrument(
            tracing::debug_span!(target: "lpm_install_timeline", "package_fetch_dispatch"),
        ),
    );

    FetchOverlapJoin {
        handle: Some(handle),
        workspace_shared: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_selected_event(
    event: lpm_resolver::SelectedPackageEvent,
    streaming_lane: &mut Option<Arc<super::fetch::V2StreamingLane>>,
    route_table: &RouteTable,
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    store_v2_handle: &Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: &Arc<Semaphore>,
    fetch_coord: &Arc<FetchCoordinator>,
    project_dir: &Path,
    gate_stats: &Arc<GateStats>,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
    omit_optional: bool,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
    seen: &mut HashSet<String>,
    tasks: &mut tokio::task::JoinSet<FetchOverlapTaskStatus>,
    stats: &mut FetchOverlapStats,
) {
    let package = install_package_from_selected_event(event, route_table, client.as_ref());
    if package.optional
        && (omit_optional
            || package.integrity.is_none()
            || dependency_engine_policy.skips_optional_mismatches())
    {
        stats.skipped_optional_count = stats.skipped_optional_count.saturating_add(1);
        return;
    }
    if !dependency_engine_policy
        .allows_dependency_materialization_on_runtime(package.node_engine.as_deref())
    {
        stats.skipped_engine_count = stats.skipped_engine_count.saturating_add(1);
        return;
    }
    if !package_platform_compatible(&package) {
        stats.skipped_platform_count = stats.skipped_platform_count.saturating_add(1);
        return;
    }
    if !admit(
        &package,
        artifact_selection,
        seen,
        route_table,
        client,
        store_v2_handle.as_deref(),
        stats,
    ) {
        return;
    }
    let rolling_min_bytes = streaming_lane.as_deref().map_or(
        super::fetch::STREAMING_V2_ROLLING_MIN_BYTES,
        super::fetch::V2StreamingLane::rolling_min_bytes,
    );
    let qualifies_for_streaming = super::resolve::is_streaming_candidate(&package)
        && package
            .unpacked_size
            .is_some_and(|size| size.get() >= rolling_min_bytes);
    let package_streaming_lane = if qualifies_for_streaming {
        streaming_lane.clone()
    } else {
        None
    };
    dispatch_install_package(
        package,
        package_streaming_lane,
        route_table,
        client,
        store,
        store_v2_handle,
        fetch_semaphore,
        fetch_coord,
        project_dir,
        gate_stats,
        fetch_extract_limiter,
        install_accounting,
        streaming_fetch,
        artifact_selection,
        None,
        tasks,
        stats,
    );
}

/// Whether the overlap fetches `package`: one it hasn't taken yet, from a
/// registry that needs none of the credentials the install's own fetch
/// handles, and not stored already. Credentials are decided before the
/// store is looked in, so what the overlap says of a private registry's
/// package doesn't depend on whether the install's own fetch stored it
/// first.
fn admit(
    package: &InstallPackage,
    _artifact_selection: ArtifactSelection,
    seen: &mut HashSet<String>,
    route_table: &RouteTable,
    client: &RegistryClient,
    store_v2: Option<&lpm_store::v2::Store>,
    stats: &mut FetchOverlapStats,
) -> bool {
    if !super::manifest::install_package_is_registry_source(package) || package.integrity.is_none()
    {
        return false;
    }
    if !seen.insert(install_pkg_key(package)) {
        return false;
    }
    if super::fetch::credentialed_private_registry(
        &route_table.route_for_package(&package.name),
        client,
    ) {
        stats.skipped_auth_count = stats.skipped_auth_count.saturating_add(1);
        return false;
    }
    if object_already_stored(package, store_v2) {
        stats.cache_hit_count = stats.cache_hit_count.saturating_add(1);
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn dispatch_install_package(
    package: InstallPackage,
    streaming_lane: Option<Arc<super::fetch::V2StreamingLane>>,
    route_table: &RouteTable,
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    store_v2_handle: &Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: &Arc<Semaphore>,
    fetch_coord: &Arc<FetchCoordinator>,
    project_dir: &Path,
    gate_stats: &Arc<GateStats>,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    tasks: &mut tokio::task::JoinSet<FetchOverlapTaskStatus>,
    stats: &mut FetchOverlapStats,
) {
    stats.dispatched_count = stats.dispatched_count.saturating_add(1);
    let target_platform = lpm_common::platform::TargetPlatform::effective();
    tasks.spawn(
        lpm_common::platform::scope_target_platform(
            target_platform,
            fetch_selected_package(
                package,
                streaming_lane,
                client.clone(),
                route_table.clone(),
                store.clone(),
                store_v2_handle.clone(),
                fetch_semaphore.clone(),
                fetch_coord.clone(),
                project_dir.to_path_buf(),
                gate_stats.clone(),
                fetch_extract_limiter.clone(),
                install_accounting,
                streaming_fetch,
                artifact_selection,
                fused_spec,
            ),
        )
        .instrument(tracing::debug_span!(target: "lpm_install_timeline", "overlap_fetch_task")),
    );
}

fn record_overlap_task(
    joined: Option<Result<FetchOverlapTaskStatus, tokio::task::JoinError>>,
    stats: &mut FetchOverlapStats,
    outcomes: &mut Vec<FetchOverlapOutcome>,
) {
    match joined {
        Some(Ok(FetchOverlapTaskStatus::Completed(outcome))) => {
            stats.completed_count = stats.completed_count.saturating_add(1);
            if let Some(timings) = outcome.timings {
                stats.record_task(timings);
            }
            outcomes.push(*outcome);
        }
        Some(Ok(FetchOverlapTaskStatus::CacheHit)) => {
            stats.cache_hit_count = stats.cache_hit_count.saturating_add(1);
        }
        Some(Ok(FetchOverlapTaskStatus::SkippedPlatform)) => {
            stats.skipped_platform_count = stats.skipped_platform_count.saturating_add(1);
        }
        Some(Ok(FetchOverlapTaskStatus::Failed)) | Some(Err(_)) => {
            stats.failed_count = stats.failed_count.saturating_add(1);
        }
        None => {}
    }
}

fn install_package_from_selected_event(
    event: lpm_resolver::SelectedPackageEvent,
    route_table: &RouteTable,
    registry_client: &RegistryClient,
) -> InstallPackage {
    let registry_url = registry_source_url_for(&event.name, route_table, registry_client);
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: event.name,
        version: event.version,
        source: format!("registry+{registry_url}"),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct: false,
        is_lpm: event.is_lpm,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: event.integrity,
        unpacked_size: event.unpacked_size,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: event.platform,
        node_engine: event.node_engine,
        optional: event.optional,
        tarball_url: event.tarball_url,
        metadata_checked_for_tarball: true,
        manifest_fingerprint: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_selected_package(
    package: InstallPackage,
    streaming_lane: Option<Arc<super::fetch::V2StreamingLane>>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    fetch_semaphore: Arc<Semaphore>,
    fetch_coord: Arc<FetchCoordinator>,
    project_dir: PathBuf,
    gate_stats: Arc<GateStats>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    streaming_fetch: bool,
    artifact_selection: ArtifactSelection,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
) -> FetchOverlapTaskStatus {
    if !package_platform_compatible(&package) {
        return FetchOverlapTaskStatus::SkippedPlatform;
    }

    let key = install_pkg_key(&package);
    let package_display = format!("{}@{}", package.name, package.version);
    let result: Result<FetchOverlapTaskStatus, LpmError> = async {
        let queue_start = Instant::now();
        let key_lock = fetch_coord.lock_for(key.clone()).await;
        let _key_guard = key_lock.lock().await;

        if fetch_coord
            .prefetched_sri_for_pin(&key, package.integrity.as_deref())
            .is_some()
            || package.store_has_for_install_layout(
                &store,
                store_v2_handle.as_deref(),
                &project_dir,
            )
            || object_already_stored(&package, store_v2_handle.as_deref())
        {
            return Ok(FetchOverlapTaskStatus::CacheHit);
        }

        let permit = fetch_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| LpmError::Internal("fetch overlap semaphore closed".into()))?;
        let queue_wait_ms = queue_start.elapsed().as_millis();
        let fetched = super::fetch::fetch_and_store_registry_with_fused_spec(
            streaming_fetch,
            &client,
            &route_table,
            &store,
            store_v2_handle.as_deref(),
            &package,
            queue_wait_ms,
            artifact_selection,
            &gate_stats,
            permit,
            &fetch_extract_limiter,
            install_accounting,
            streaming_lane.as_deref().map_or(
                V2StreamingEligibility::Disabled,
                V2StreamingEligibility::CriticalCandidate,
            ),
            None,
            fused_spec.clone(),
            None,
            &[],
        )
        .await;
        let (computed_sri, timings, final_url, mut extracted_object, fused_link_entry, _) =
            match fetched {
                Ok(values) => values,
                Err(error) => {
                    if package.optional
                        && super::fetch::is_skippable_optional_download_error(&error)
                    {
                        fetch_coord
                            .failed_optional_downloads
                            .insert(key.clone(), error.to_string());
                    }
                    return Err(package_fetch_error(error, &package));
                }
            };
        fetch_coord.record_prefetched_sri(
            key.clone(),
            computed_sri.clone(),
            package.integrity.as_deref(),
        );
        if let Some(store_v2_arc) = store_v2_handle.as_ref() {
            let already_listed = extracted_object
                .as_ref()
                .is_some_and(|obj| obj.has_verified_for(&package.name, &package.version));
            if !already_listed {
                let store_v2_bind = Arc::clone(store_v2_arc);
                let sri_bind = computed_sri.clone();
                let name_bind = package.name.clone();
                let version_bind = package.version.clone();
                let (persisted, new_identity) = tokio::task::spawn_blocking(move || {
                    store_v2_bind.record_verified_for_with_identity(
                        &sri_bind,
                        &name_bind,
                        &version_bind,
                    )
                })
                .await
                .unwrap_or((false, None));
                if let Some(extracted) = extracted_object.as_mut() {
                    if persisted {
                        extracted.refresh_published_record_identity(new_identity);
                    }
                    extracted.record_verified_for_in_memory(&package.name, &package.version);
                }
            }
        }
        let fused_pkg_dir = if let (Some(store_v2), Some(spec), Some(entry)) = (
            store_v2_handle.as_deref(),
            fused_spec.as_ref(),
            fused_link_entry.as_ref(),
        ) {
            let fused_identity = extracted_object.as_ref().map_or_else(
                lpm_store::v2::WarmManifestIdentity::default,
                |extracted| lpm_store::v2::WarmManifestIdentity {
                    manifest_name: extracted.manifest_name().map(str::to_string),
                    manifest_version: extracted.manifest_version().map(str::to_string),
                    verified_for: extracted.verified_for().to_vec(),
                },
            );
            fetch_coord.record_fused_v2_link(store_v2, &spec.graph_key, entry, fused_identity);
            Some(store_v2.paths().link_package_dir(&spec.graph_key))
        } else {
            None
        };
        if let (Some(store_v2), Some(extracted)) = (store_v2_handle.as_deref(), extracted_object) {
            if let Some(coordinator) = super::workspace_materialization::current()
                && !store_v2.uses_file_cas()
                && store_v2.object_integrity_policy()
                    == lpm_store::v2::ObjectIntegrityPolicy::Source
                && !store_v2.security_analysis_policy().is_enabled()
            {
                let (sri, mut reusable) = extracted.clone().into_reusable();
                if let Some(ref resolved) = fused_pkg_dir {
                    reusable.path = resolved.clone();
                }
                coordinator.record_fresh_object(store_v2, sri, reusable);
            }
            if let Some(resolved) = fused_pkg_dir {
                fetch_coord.record_fresh_v2_object_with_dir(store_v2, extracted, resolved);
            } else {
                fetch_coord.record_fresh_v2_object(store_v2, extracted);
            }
        }

        Ok(FetchOverlapTaskStatus::Completed(Box::new(
            FetchOverlapOutcome {
                key,
                package_display: package_display.clone(),
                computed_sri: Some(computed_sri),
                timings: Some(timings),
                final_url: Some(final_url),
            },
        )))
    }
    .await;

    match result {
        Ok(status) => status,
        Err(err) => {
            tracing::debug!(
                "fetch overlap for {} failed before final fetch classification: {err}",
                package_display
            );
            FetchOverlapTaskStatus::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_fetch_overlap_drain_aborts_its_pending_task() {
        let cancelled = tokio_util::sync::CancellationToken::new();
        let guard = cancelled.clone().drop_guard();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            let _ = started_tx.send(());
            futures::future::pending().await
        });
        let abort = handle.abort_handle();
        let join = FetchOverlapJoin {
            handle: Some(handle),
            workspace_shared: false,
        };
        started_rx.await.unwrap();
        let mut drain = Box::pin(join.drain());
        assert!(futures::poll!(drain.as_mut()).is_pending());
        drop(drain);
        let stopped =
            tokio::time::timeout(std::time::Duration::from_secs(1), cancelled.cancelled())
                .await
                .is_ok();
        abort.abort();
        assert!(stopped, "cancelling drain must retain abort ownership");
    }

    fn workspace_fetch_package(integrity: &str, tarball_url: &str) -> InstallPackage {
        InstallPackage {
            instance_id: None,
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            name: "shared-package".to_string(),
            version: "1.0.0".to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            integrity: Some(integrity.to_string()),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: Some(tarball_url.to_string()),
            metadata_checked_for_tarball: true,
            manifest_fingerprint: None,
        }
    }

    #[test]
    fn package_dispatch_download_retains_install_timeline_ancestry() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use tracing_subscriber::{Layer, layer::SubscriberExt, registry::LookupSpan};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        #[derive(Clone, Default)]
        struct FetchAncestry(Arc<std::sync::Mutex<Vec<Vec<&'static str>>>>);

        impl<S> Layer<S> for FetchAncestry
        where
            S: tracing::Subscriber + for<'a> LookupSpan<'a>,
        {
            fn on_new_span(
                &self,
                attrs: &tracing::span::Attributes<'_>,
                id: &tracing::Id,
                context: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if attrs.metadata().name() == "tarball_fetch" {
                    let ancestry = context
                        .span(id)
                        .unwrap()
                        .scope()
                        .from_root()
                        .map(|span| span.name())
                        .collect();
                    self.0.lock().unwrap().push(ancestry);
                }
            }
        }

        let ancestry = FetchAncestry::default();
        let subscriber = tracing_subscriber::registry().with(ancestry.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        crate::test_tracing::with_default(subscriber, || {
            runtime.block_on(async {
                let manifest = br#"{"name":"shared-package","version":"1.0.0"}"#;
                let encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                let mut archive = tar::Builder::new(encoder);
                let mut header = tar::Header::new_gnu();
                header.set_size(manifest.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                archive
                    .append_data(&mut header, "package/package.json", &manifest[..])
                    .unwrap();
                let body = archive.into_inner().unwrap().finish().unwrap();
                let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path("/shared-package.tgz"))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                    .expect(1)
                    .mount(&server)
                    .await;
                let directory = tempfile::tempdir().unwrap();
                let client = Arc::new(
                    RegistryClient::new()
                        .with_npm_registry_url(server.uri())
                        .with_cache_dir(None),
                );
                let package = workspace_fetch_package(
                    &integrity,
                    &format!("{}/shared-package.tgz", server.uri()),
                );
                let store = PackageStore::at(directory.path().join("store"));
                let store_v2 =
                    Arc::new(lpm_store::v2::Store::at(directory.path().join("store-v2")));
                let drain = async {
                    spawn_fetch_overlap_for_packages(
                        vec![package],
                        client,
                        RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
                        store,
                        Some(store_v2),
                        Arc::new(Semaphore::new(1)),
                        Arc::new(FetchCoordinator::default()),
                        directory.path().to_path_buf(),
                        Arc::new(GateStats::default()),
                        None,
                        ManagedInstallAccounting,
                        true,
                        ArtifactSelection::FreshResolution {
                            lockfiles_preserved: false,
                        },
                        None,
                        None,
                    )
                    .drain()
                    .await
                }
                .instrument(
                    tracing::debug_span!(target: "lpm_install_timeline", "install_pipeline"),
                );
                let result = tokio::time::timeout(std::time::Duration::from_secs(5), drain)
                    .await
                    .expect("package dispatcher must finish")
                    .unwrap();
                assert_eq!(result.stats.completed_count, 1);
                assert_eq!(result.stats.failed_count, 0);
                assert_eq!(result.outcomes.len(), 1);
            })
        });
        assert_eq!(
            *ancestry.0.lock().unwrap(),
            vec![vec![
                "install_pipeline",
                "package_fetch_dispatch",
                "overlap_fetch_task",
                "tarball_fetch"
            ]]
        );
    }

    #[tokio::test]
    async fn fetch_overlap_streams_its_largest_package() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        let mut packages = Vec::new();
        for (name, unpacked_size) in [("small-package", 16), ("large-package", 1 << 20)] {
            let manifest = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, "package/package.json", manifest.as_bytes())
                .unwrap();
            let body = archive.into_inner().unwrap().finish().unwrap();
            let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
            Mock::given(method("GET"))
                .and(path(format!("/{name}.tgz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .expect(1)
                .mount(&server)
                .await;
            let mut package =
                workspace_fetch_package(&integrity, &format!("{}/{name}.tgz", server.uri()));
            package.name = name.to_string();
            package.unpacked_size = std::num::NonZeroU64::new(unpacked_size);
            packages.push(package);
        }
        let directory = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let lane = Arc::new(super::super::fetch::V2StreamingLane::default());

        let result = spawn_fetch_overlap_for_packages(
            packages,
            client,
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store")),
            Some(Arc::new(lpm_store::v2::Store::at(
                directory.path().join("store-v2"),
            ))),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            true,
            ArtifactSelection::FreshResolution {
                lockfiles_preserved: false,
            },
            Some(Arc::clone(&lane)),
            None,
        )
        .drain()
        .await
        .unwrap();

        assert_eq!(result.stats.completed_count, 2);
        assert_eq!(result.stats.failed_count, 0);
        assert!(lane.claims_count() >= 1, "the overlap streams a package");
    }

    /// The overlap decides on credentials before it looks in the store, so
    /// what it says of a private registry's package doesn't depend on
    /// whether the install's own fetch stored it first.
    #[tokio::test]
    async fn a_private_registry_s_package_is_skipped_for_its_credentials_even_once_stored() {
        let manifest = br#"{"name":"shared-package","version":"1.0.0"}"#;
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "package/package.json", &manifest[..])
            .unwrap();
        let body = archive.into_inner().unwrap().finish().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store_v2 = Arc::new(lpm_store::v2::Store::at(directory.path().join("store-v2")));
        let (_, integrity, _) = store_v2.extract_object_from_bytes(&body, None).unwrap();
        let registry = "https://npm.internal.example";
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={registry}/\n//npm.internal.example/:_authToken=test-token\n"),
            "test-npmrc",
            &|_| None,
        );
        let route_table =
            RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).expect("route table");
        let stored = workspace_fetch_package(&integrity, &format!("{registry}/stored.tgz"));
        assert!(super::super::fetch::credentialed_private_registry(
            &route_table.route_for_package(&stored.name),
            &RegistryClient::new(),
        ));

        let result = spawn_fetch_overlap_for_packages(
            vec![stored],
            Arc::new(RegistryClient::new().with_cache_dir(None)),
            route_table,
            PackageStore::at(directory.path().join("store")),
            Some(store_v2),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            true,
            ArtifactSelection::FreshResolution {
                lockfiles_preserved: false,
            },
            None,
            None,
        )
        .drain()
        .await
        .unwrap();

        assert_eq!(result.stats.skipped_auth_count, 1);
        assert_eq!(result.stats.cache_hit_count, 0);
        assert_eq!(result.stats.dispatched_count, 0);
    }

    #[tokio::test]
    async fn fetch_overlap_leaves_stored_and_foreign_packages_alone() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let manifest = br#"{"name":"stored-package","version":"1.0.0"}"#;
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "package/package.json", &manifest[..])
            .unwrap();
        let body = archive.into_inner().unwrap().finish().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store_v2 = Arc::new(lpm_store::v2::Store::at(directory.path().join("store-v2")));
        let (_, integrity, _) = store_v2.extract_object_from_bytes(&body, None).unwrap();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let mut stored =
            workspace_fetch_package(&integrity, &format!("{}/stored.tgz", server.uri()));
        stored.name = "stored-package".to_string();
        let mut foreign =
            workspace_fetch_package("sha512-foreign", &format!("{}/foreign.tgz", server.uri()));
        foreign.name = "foreign-package".to_string();
        foreign.platform = Some(lpm_resolver::PlatformMeta {
            os: vec!["aix".to_string()],
            ..Default::default()
        });

        let result = spawn_fetch_overlap_for_packages(
            vec![stored, foreign],
            Arc::new(
                RegistryClient::new()
                    .with_npm_registry_url(server.uri())
                    .with_cache_dir(None),
            ),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store")),
            Some(store_v2),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            true,
            ArtifactSelection::FreshResolution {
                lockfiles_preserved: false,
            },
            None,
            None,
        )
        .drain()
        .await
        .unwrap();

        assert_eq!(result.stats.cache_hit_count, 1);
        assert_eq!(result.stats.skipped_platform_count, 1);
        assert_eq!(result.stats.dispatched_count, 0);
    }

    #[test]
    fn a_prefetch_of_part_of_an_install_keeps_clear_of_the_streaming_slots_its_largest_downloads_need()
     {
        let sized = |name: &str, size: u64| {
            let mut package = workspace_fetch_package("sha512-test", "https://example.invalid");
            package.name = name.to_string();
            package.unpacked_size = std::num::NonZeroU64::new(size);
            package
        };
        let mut foreign = sized("foreign-binary", 1 << 34);
        foreign.platform = Some(lpm_resolver::PlatformMeta {
            os: vec!["aix".to_string()],
            ..Default::default()
        });
        let next = sized("next", 198 << 20);
        let swc = sized("swc-binary", 94 << 20);
        let large = sized("large-library", 40 << 20);
        let library = sized("library", 1 << 20);
        let all = vec![
            next.clone(),
            swc.clone(),
            large.clone(),
            library.clone(),
            foreign,
        ];

        // The optional binary outside the prefetch keeps its slot: the
        // prefetch streams only `next`, and leaves the other large package to
        // the fetch phase instead of spooling it now.
        assert_eq!(
            prefetch_streaming(
                &[next.clone(), large.clone(), library.clone()],
                Some(&all),
                2
            ),
            PrefetchStreaming {
                streamed: vec![install_pkg_key(&next)],
                rolling: false,
                defer_rolling: true,
            }
        );
        // Carrying all of the largest downloads, it streams as usual.
        assert_eq!(
            prefetch_streaming(
                &[next.clone(), swc.clone(), large, library.clone()],
                Some(&all),
                2,
            ),
            PrefetchStreaming {
                streamed: vec![install_pkg_key(&next), install_pkg_key(&swc)],
                rolling: true,
                defer_rolling: false,
            }
        );
        // Peer instances of one tarball take one place, and a small runner-up
        // is no streaming candidate.
        let mut next_peer = next.clone();
        next_peer.instance_id = None;
        assert_eq!(
            prefetch_streaming(&[next.clone(), next_peer, library], None, 2),
            PrefetchStreaming {
                streamed: vec![install_pkg_key(&next)],
                rolling: true,
                defer_rolling: false,
            }
        );
    }

    #[test]
    fn fetch_overlap_defaults_on_for_fresh_fusion_installs() {
        assert!(fetch_overlap_enabled_from_value(true, false, false, None));
    }

    #[test]
    fn fetch_overlap_can_be_disabled_by_environment_value() {
        assert!(!fetch_overlap_enabled_from_value(
            true,
            false,
            false,
            Some("0")
        ));
    }

    #[test]
    fn fetch_overlap_stays_off_outside_fusion_or_force_installs() {
        assert!(!fetch_overlap_enabled_from_value(false, false, false, None));
        assert!(!fetch_overlap_enabled_from_value(true, true, false, None));
    }

    #[test]
    fn fetch_overlap_stays_off_when_dev_dependencies_are_omitted() {
        assert!(!fetch_overlap_enabled_from_value(true, false, true, None));
    }

    #[test]
    fn fetch_overlap_min_selected_default_skips_tiny_graphs() {
        assert_eq!(DEFAULT_FETCH_OVERLAP_MIN_SELECTED, 16);
    }

    #[test]
    fn workspace_fetch_identity_ignores_importer_graph_projection() {
        let first = workspace_fetch_package("sha512-shared", "https://registry.test/shared.tgz");
        let mut second = first.clone();
        second.dependencies = vec![("child".to_string(), "2.0.0".to_string())];
        second.peers = vec![lpm_common::PeerEdge::registry("peer", "peer", "3.0.0")];
        second.is_direct = true;
        second.root_link_names = Some(vec!["alias".to_string()]);

        assert_eq!(
            workspace_fetch_identity(&first),
            workspace_fetch_identity(&second)
        );
    }

    #[test]
    fn workspace_fetch_identity_separates_integrity_expectations() {
        let first = workspace_fetch_package("sha512-first", "https://registry.test/shared.tgz");
        let second = workspace_fetch_package("sha512-second", "https://registry.test/shared.tgz");

        assert_ne!(
            workspace_fetch_identity(&first),
            workspace_fetch_identity(&second)
        );
    }

    #[test]
    fn workspace_fetch_identity_separates_tarball_urls() {
        let first = workspace_fetch_package("sha512-shared", "https://registry.test/first.tgz");
        let second = workspace_fetch_package("sha512-shared", "https://registry.test/second.tgz");

        assert_ne!(
            workspace_fetch_identity(&first),
            workspace_fetch_identity(&second)
        );
    }

    #[test]
    fn workspace_fetch_completion_fans_out_without_double_counting_dispatch() {
        let (owner_tx, mut owner_rx) = tokio::sync::oneshot::channel();
        let (reuse_tx, mut reuse_rx) = tokio::sync::oneshot::channel();
        let mut states = HashMap::from([(
            "shared".to_string(),
            WorkspaceFetchState::Running(vec![
                WorkspaceFetchSubscriber {
                    tx: owner_tx,
                    dispatched: true,
                },
                WorkspaceFetchSubscriber {
                    tx: reuse_tx,
                    dispatched: false,
                },
            ]),
        )]);

        finish_workspace_fetch(
            &mut states,
            "shared".to_string(),
            Arc::new(FetchOverlapTaskStatus::CacheHit),
        );

        assert!(owner_rx.try_recv().expect("owner completion").dispatched);
        assert!(!reuse_rx.try_recv().expect("reuse completion").dispatched);
    }

    #[tokio::test]
    async fn selected_event_overlap_excludes_unverified_packages_from_streaming_lane() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        let build_tgz = |name: &str| {
            let manifest = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, "package/package.json", manifest.as_bytes())
                .unwrap();
            let body = archive.into_inner().unwrap().finish().unwrap();
            let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
            (body, integrity)
        };

        let (unverified_body, _) = build_tgz("huge-unverified");
        Mock::given(method("GET"))
            .and(path("/huge-unverified.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(unverified_body))
            .expect(0)
            .mount(&server)
            .await;

        let directory = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let lane = Arc::new(super::super::fetch::V2StreamingLane::default());
        let policy = Arc::new(
            crate::engine_check::prepare_dependency_policy_reusing(
                directory.path(),
                true,
                false,
                crate::engine_check::NodeVersionReuse::default(),
            )
            .unwrap(),
        );
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let join = spawn_fetch_overlap_dispatcher(
            rx,
            client,
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store")),
            Some(Arc::new(lpm_store::v2::Store::at(
                directory.path().join("store-v2"),
            ))),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            policy,
            false,
            true,
            Some(Arc::clone(&lane)),
            1,
        );
        tx.send(lpm_resolver::SelectedPackageEvent {
            name: "huge-unverified".to_string(),
            version: "1.0.0".to_string(),
            tarball_url: Some(format!("{}/huge-unverified.tgz", server.uri())),
            integrity: None,
            is_lpm: false,
            optional: false,
            platform: None,
            node_engine: None,
            unpacked_size: std::num::NonZeroU64::new(
                super::super::fetch::LARGE_V2_STREAMING_OBJECT_BYTES * 4,
            ),
        })
        .await
        .unwrap();
        drop(tx);

        let result = join.drain().await.unwrap();
        assert_eq!(result.stats.dispatched_count, 0);
        assert_eq!(result.stats.completed_count, 0);
        assert_eq!(
            lane.claims_count(),
            0,
            "packages without integrity metadata must not be prefetched or claim the streaming lane"
        );
    }

    #[tokio::test]
    async fn selected_event_overlap_fetches_compatible_optional_packages_unless_omitted() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        let manifest = br#"{"name":"optional-native","version":"1.0.0"}"#;
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "package/package.json", &manifest[..])
            .unwrap();
        let body = archive.into_inner().unwrap().finish().unwrap();
        let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

        Mock::given(method("GET"))
            .and(path("/optional-native.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(1)
            .mount(&server)
            .await;

        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"overlap-optional-test","version":"1.0.0"}"#,
        )
        .unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let policy = Arc::new(
            crate::engine_check::prepare_dependency_policy_reusing(
                directory.path(),
                true,
                false,
                crate::engine_check::NodeVersionReuse::default(),
            )
            .unwrap(),
        );
        let strict_policy = Arc::new(
            crate::engine_check::DependencyEnginePolicy::for_test_recorded_node(
                directory.path(),
                "20.11.0",
            ),
        );

        let compatible_event = lpm_resolver::SelectedPackageEvent {
            name: "optional-native".to_string(),
            version: "1.0.0".to_string(),
            tarball_url: Some(format!("{}/optional-native.tgz", server.uri())),
            integrity: Some(integrity.clone()),
            is_lpm: false,
            optional: true,
            platform: None,
            node_engine: None,
            unpacked_size: std::num::NonZeroU64::new(
                super::super::fetch::LARGE_V2_STREAMING_OBJECT_BYTES * 2,
            ),
        };
        let foreign_event = lpm_resolver::SelectedPackageEvent {
            name: "optional-foreign".to_string(),
            version: "1.0.0".to_string(),
            tarball_url: Some(format!("{}/optional-foreign.tgz", server.uri())),
            integrity: Some(integrity),
            is_lpm: false,
            optional: true,
            platform: Some(lpm_resolver::PlatformMeta {
                os: vec!["aix".to_string()],
                ..Default::default()
            }),
            node_engine: None,
            unpacked_size: None,
        };

        let lane = Arc::new(super::super::fetch::V2StreamingLane::default());
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let join = spawn_fetch_overlap_dispatcher(
            rx,
            Arc::clone(&client),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store")),
            Some(Arc::new(lpm_store::v2::Store::at(
                directory.path().join("store-v2"),
            ))),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            Arc::clone(&policy),
            false,
            true,
            Some(Arc::clone(&lane)),
            1,
        );
        tx.send(compatible_event.clone()).await.unwrap();
        tx.send(foreign_event).await.unwrap();
        drop(tx);

        let result = join.drain().await.unwrap();
        assert_eq!(result.stats.completed_count, 1);
        assert_eq!(result.stats.skipped_platform_count, 1);
        assert_eq!(result.stats.skipped_optional_count, 0);
        assert_eq!(
            lane.claims_count(),
            1,
            "compatible large optional packages may stream through the rolling lane"
        );

        let (tx_omitted, rx_omitted) = tokio::sync::mpsc::channel(4);
        let omitted_join = spawn_fetch_overlap_dispatcher(
            rx_omitted,
            client,
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store-omitted")),
            Some(Arc::new(lpm_store::v2::Store::at(
                directory.path().join("store-v2-omitted"),
            ))),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            policy,
            true,
            true,
            None,
            1,
        );
        tx_omitted.send(compatible_event.clone()).await.unwrap();
        drop(tx_omitted);

        let omitted_result = omitted_join.drain().await.unwrap();
        assert_eq!(omitted_result.stats.dispatched_count, 0);
        assert_eq!(omitted_result.stats.skipped_optional_count, 1);

        let (tx_strict, rx_strict) = tokio::sync::mpsc::channel(4);
        let strict_join = spawn_fetch_overlap_dispatcher(
            rx_strict,
            Arc::new(
                RegistryClient::new()
                    .with_npm_registry_url(server.uri())
                    .with_cache_dir(None),
            ),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            PackageStore::at(directory.path().join("store-strict")),
            Some(Arc::new(lpm_store::v2::Store::at(
                directory.path().join("store-v2-strict"),
            ))),
            Arc::new(Semaphore::new(4)),
            Arc::new(FetchCoordinator::default()),
            directory.path().to_path_buf(),
            Arc::new(GateStats::default()),
            None,
            ManagedInstallAccounting,
            strict_policy,
            false,
            true,
            None,
            1,
        );
        tx_strict.send(compatible_event).await.unwrap();
        drop(tx_strict);

        let strict_result = strict_join.drain().await.unwrap();
        assert_eq!(strict_result.stats.dispatched_count, 0);
        assert_eq!(strict_result.stats.skipped_optional_count, 1);
    }

    #[test]
    fn pending_workspace_fetch_heap_drains_largest_first_then_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let context = Arc::new(WorkspaceFetchRequestContext {
            client: Arc::new(RegistryClient::new().with_cache_dir(None)),
            route_table: RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            store: PackageStore::at(dir.path().join("store")),
            store_v2_handle: None,
            fetch_semaphore: Arc::new(Semaphore::new(2)),
            fetch_coord: Arc::new(FetchCoordinator::default()),
            project_dir: dir.path().to_path_buf(),
            gate_stats: Arc::new(GateStats::default()),
            fetch_extract_limiter: None,
            install_accounting: ManagedInstallAccounting,
            streaming_fetch: false,
            artifact_selection: ArtifactSelection::FreshResolution {
                lockfiles_preserved: false,
            },
        });
        let make = |seq: u64, size: u64, name: &str| {
            let mut package = workspace_fetch_package(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                &format!("https://example.invalid/{name}.tgz"),
            );
            package.name = name.to_string();
            package.unpacked_size = std::num::NonZeroU64::new(size);
            PendingWorkspaceFetch {
                seq,
                unpacked_size: size,
                payload: Box::new(PendingWorkspaceFetchPayload {
                    identity: name.to_string(),
                    target_platform: lpm_common::platform::TargetPlatform::host(),
                    package,
                    context: Arc::clone(&context),
                    timeline: tracing::Span::none(),
                }),
            }
        };

        let mut heap = std::collections::BinaryHeap::new();
        heap.push(make(0, 100, "small-first"));
        heap.push(make(1, 500, "large-first"));
        heap.push(make(2, 100, "small-second"));
        heap.push(make(3, 500, "large-second"));
        heap.push(make(4, 0, "unknown-size"));

        let order: Vec<String> = std::iter::from_fn(|| heap.pop())
            .map(|item| item.payload.identity)
            .collect();
        assert_eq!(
            order,
            vec![
                "large-first",
                "large-second",
                "small-first",
                "small-second",
                "unknown-size",
            ]
        );
    }

    #[tokio::test]
    async fn fetch_overlap_single_and_workspace_workers_preserve_scoped_cross_arch_target_platform()
    {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let host = lpm_common::platform::TargetPlatform::host();
        let other_cpu = if host.cpu == "arm64" { "x64" } else { "arm64" };
        let scoped_target =
            lpm_common::platform::TargetPlatform::new(host.os, other_cpu, host.libc);

        let server = MockServer::start().await;
        let manifest = br#"{"name":"optional-cross-arch","version":"1.0.0"}"#;
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "package/package.json", &manifest[..])
            .unwrap();
        let body = archive.into_inner().unwrap().finish().unwrap();
        let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

        Mock::given(method("GET"))
            .and(path("/optional-cross-arch.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(2)
            .mount(&server)
            .await;

        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"overlap-cross-arch-test","version":"1.0.0"}"#,
        )
        .unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let policy = Arc::new(
            crate::engine_check::prepare_dependency_policy_reusing(
                directory.path(),
                true,
                false,
                crate::engine_check::NodeVersionReuse::default(),
            )
            .unwrap(),
        );

        let cross_arch_event = lpm_resolver::SelectedPackageEvent {
            name: "optional-cross-arch".to_string(),
            version: "1.0.0".to_string(),
            tarball_url: Some(format!("{}/optional-cross-arch.tgz", server.uri())),
            integrity: Some(integrity),
            is_lpm: false,
            optional: true,
            platform: Some(lpm_resolver::PlatformMeta {
                os: vec![host.os.to_string()],
                cpu: vec![other_cpu.to_string()],
                libc: host.libc.into_iter().map(str::to_string).collect(),
            }),
            node_engine: None,
            unpacked_size: None,
        };

        lpm_common::platform::scope_target_platform(scoped_target, async {
            // 1. Single-project overlap dispatcher -> `dispatch_install_package` worker task.
            let (tx_single, rx_single) = tokio::sync::mpsc::channel(4);
            let single_join = spawn_fetch_overlap_dispatcher(
                rx_single,
                Arc::clone(&client),
                RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
                PackageStore::at(directory.path().join("store-single")),
                Some(Arc::new(lpm_store::v2::Store::at(
                    directory.path().join("store-v2-single"),
                ))),
                Arc::new(Semaphore::new(4)),
                Arc::new(FetchCoordinator::default()),
                directory.path().to_path_buf(),
                Arc::new(GateStats::default()),
                None,
                ManagedInstallAccounting,
                Arc::clone(&policy),
                false,
                true,
                None,
                1,
            );
            tx_single.send(cross_arch_event.clone()).await.unwrap();
            drop(tx_single);

            let single_result = single_join.drain().await.unwrap();
            assert_eq!(
                single_result.stats.skipped_platform_count, 0,
                "single-project overlap worker must inherit scoped cross-arch target platform"
            );
            assert_eq!(single_result.stats.completed_count, 1);

            // 2. Workspace fetch overlap hub -> `spawn_one` worker task.
            let hub = Arc::new(WorkspaceFetchOverlapHub::new(2));
            let (tx_ws, rx_ws) = tokio::sync::mpsc::channel(4);
            let ws_join = spawn_workspace_fetch_overlap_dispatcher(
                hub,
                rx_ws,
                client,
                RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
                PackageStore::at(directory.path().join("store-ws")),
                Some(Arc::new(lpm_store::v2::Store::at(
                    directory.path().join("store-v2-ws"),
                ))),
                Arc::new(Semaphore::new(4)),
                Arc::new(FetchCoordinator::default()),
                directory.path().to_path_buf(),
                Arc::new(GateStats::default()),
                None,
                ManagedInstallAccounting,
                policy,
                false,
                true,
            );
            tx_ws.send(cross_arch_event).await.unwrap();
            drop(tx_ws);

            let ws_result = ws_join.drain().await.unwrap();
            assert_eq!(
                ws_result.stats.skipped_platform_count, 0,
                "workspace fetch overlap hub worker must inherit scoped cross-arch target platform"
            );
            assert_eq!(ws_result.stats.completed_count, 1);
        })
        .await;
    }
}
