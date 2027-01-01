use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::{InstallOmitPolicy, InstallPackage, LpmError, PeerWarning, install_pkg_key};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct IncrementalDeltaKey {
    pub(super) route: lpm_registry::WorkspaceResolutionKey,
    pub(super) auto_install_peers: bool,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
    pub(super) deps: Vec<(String, String)>,
    pub(super) optional_roots: Vec<String>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct WorkspaceRouteClientKey {
    client_identity: [u8; 32],
    route_key: lpm_registry::WorkspaceResolutionKey,
    eager_tls_origins: Vec<lpm_registry::OriginKey>,
}

type SharedRouteClientSlot = Arc<std::sync::Mutex<Option<lpm_registry::RegistryClient>>>;

#[derive(Default)]
struct PartitionedWorkspaceCaches {
    fact_caches:
        std::sync::Mutex<HashMap<lpm_registry::WorkspaceResolutionKey, lpm_resolver::SharedCache>>,
    metadata_concurrency: std::sync::Mutex<
        HashMap<lpm_registry::WorkspaceResolutionKey, lpm_resolver::SharedMetadataConcurrency>,
    >,
    route_clients: std::sync::Mutex<HashMap<WorkspaceRouteClientKey, SharedRouteClientSlot>>,
}

impl PartitionedWorkspaceCaches {
    fn clear_fact_caches(&self) {
        self.fact_caches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn fact_cache_for(
        &self,
        route_key: &lpm_registry::WorkspaceResolutionKey,
    ) -> lpm_resolver::SharedCache {
        let mut map = self
            .fact_caches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            map.entry(route_key.clone())
                .or_insert_with(|| Arc::new(dashmap::DashMap::new())),
        )
    }

    fn metadata_concurrency_for(
        &self,
        route_key: &lpm_registry::WorkspaceResolutionKey,
        requested_fanout: usize,
    ) -> Option<lpm_resolver::SharedMetadataConcurrency> {
        let requested_fanout = requested_fanout.max(1);
        let mut map = self
            .metadata_concurrency
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let concurrency = map
            .entry(route_key.clone())
            .or_insert_with(|| lpm_resolver::SharedMetadataConcurrency::new(requested_fanout));
        (concurrency.limit() == requested_fanout).then(|| concurrency.clone())
    }

    fn shared_route_client_for(
        &self,
        client: &lpm_registry::RegistryClient,
        route_key: lpm_registry::WorkspaceResolutionKey,
        tls: &lpm_registry::TlsOverrides,
        eager_origins: &[lpm_registry::OriginKey],
        npmrc: Arc<lpm_registry::NpmrcConfig>,
    ) -> Result<lpm_registry::RegistryClient, LpmError> {
        let mut eager_tls_origins: Vec<lpm_registry::OriginKey> = eager_origins
            .iter()
            .filter(|origin| {
                tls.per_origin
                    .get(*origin)
                    .is_some_and(|overrides| !overrides.is_empty())
            })
            .cloned()
            .collect();
        eager_tls_origins.sort_unstable_by(|left, right| {
            left.host_lower
                .cmp(&right.host_lower)
                .then_with(|| left.port.cmp(&right.port))
        });
        eager_tls_origins.dedup();
        let key = WorkspaceRouteClientKey {
            client_identity: client.transport_cache_identity(),
            route_key,
            eager_tls_origins,
        };
        let slot = {
            let mut map = self
                .route_clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(std::sync::Mutex::new(None))),
            )
        };
        {
            let guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone_with_config());
            }
        }
        let build_or_reuse = || -> Result<lpm_registry::RegistryClient, LpmError> {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone_with_config());
            }
            let mut built = client
                .clone_with_config()
                .with_tls_overrides_for(tls, eager_origins)?
                .with_npmrc_config(Arc::clone(&npmrc));
            if client.has_metadata_memory_cache() {
                built = built.clone_with_metadata_memory_cache();
            }
            *guard = Some(built.clone_with_config());
            Ok(built)
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(build_or_reuse)
            }
            _ => build_or_reuse(),
        }
    }
}

pub(super) struct WorkspaceResolutionCoordinator {
    resolution_permits: Arc<Semaphore>,
    isolated_resolution_permits: Arc<Semaphore>,
    post_union_materialization_permits: Arc<Semaphore>,
    reserved_root_permit: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    release_age_reference_unix: i64,
    target_count: usize,
    materialized: Box<[TargetCompletion]>,
    fetch_overlap_hubs: std::sync::Mutex<
        HashMap<
            lpm_registry::WorkspaceResolutionKey,
            Arc<super::fetch_overlap::WorkspaceFetchOverlapHub>,
        >,
    >,
    caches: PartitionedWorkspaceCaches,
    delta_resolve_flight: super::workspace_materialization::SingleFlight<
        IncrementalDeltaKey,
        Arc<lpm_resolver::ResolveResult>,
        (),
    >,
    root_index: Option<usize>,
    root_provider_state: RootProviderState,
    union: Option<WorkspaceUnionState>,
    /// The importer that failed first, recorded before the others waiting on
    /// it are woken.
    first_failure: OnceLock<usize>,
    warned_override_messages: std::sync::Mutex<HashSet<String>>,
}

impl WorkspaceResolutionCoordinator {
    #[cfg(test)]
    pub(super) fn new(target_count: usize, resolution_concurrency: usize) -> Self {
        Self::new_at_unix(
            target_count,
            resolution_concurrency,
            current_unix_timestamp(),
        )
    }

    pub(super) fn new_at_unix(
        target_count: usize,
        resolution_concurrency: usize,
        release_age_reference_unix: i64,
    ) -> Self {
        let bounded_workers = std::thread::available_parallelism()
            .map_or(4, usize::from)
            .clamp(4, 8);
        // Post-union materialization permits bound concurrent member LinkPlanV2
        // memory for 300+ member monorepos (CPU/I/O concurrency is already
        // bounded by `v2_link_task_semaphore`, `fetch_semaphore`, and
        // `fetch_extract_limiter`). Allowing up to 16 members on >=4 GiB hosts
        // prevents small members from starving large ones behind the union
        // download stream on 4-vCPU runners.
        const ONE_GIB: u64 = 1024 * 1024 * 1024;
        const FOUR_GIB: u64 = 4 * ONE_GIB;
        let post_union_permits = match lpm_common::resources::effective_memory_limit_bytes() {
            Some(bytes) if bytes < ONE_GIB => bounded_workers.min(4),
            Some(bytes) if bytes < FOUR_GIB => bounded_workers.max(8),
            _ => bounded_workers.max(16),
        };
        Self {
            resolution_permits: Arc::new(Semaphore::new(resolution_concurrency.max(1))),
            isolated_resolution_permits: Arc::new(Semaphore::new(bounded_workers)),
            post_union_materialization_permits: Arc::new(Semaphore::new(post_union_permits)),
            reserved_root_permit: std::sync::Mutex::new(None),
            release_age_reference_unix,
            target_count,
            materialized: (0..target_count)
                .map(|_| TargetCompletion::default())
                .collect(),
            fetch_overlap_hubs: std::sync::Mutex::new(HashMap::new()),
            caches: PartitionedWorkspaceCaches::default(),
            delta_resolve_flight: super::workspace_materialization::SingleFlight::default(),
            root_index: None,
            root_provider_state: RootProviderState::new(),
            union: None,
            first_failure: OnceLock::new(),
            warned_override_messages: std::sync::Mutex::new(HashSet::new()),
        }
    }

    pub(super) fn new_with_root_at_unix(
        target_count: usize,
        resolution_concurrency: usize,
        root_index: usize,
        release_age_reference_unix: i64,
    ) -> Self {
        let mut coordinator = Self::new_at_unix(
            target_count,
            resolution_concurrency,
            release_age_reference_unix,
        );
        coordinator.root_index = Some(root_index);
        // Spawn order does not guarantee poll order. Members must not take
        // every permit while waiting for the root's peer-provider snapshot.
        coordinator.reserved_root_permit = std::sync::Mutex::new(Some(
            Arc::clone(&coordinator.resolution_permits)
                .try_acquire_owned()
                .expect("a new workspace coordinator has a resolution permit"),
        ));
        coordinator
    }

    pub(super) fn new_union_at_unix(
        target_count: usize,
        root_index: Option<usize>,
        release_age_reference_unix: i64,
    ) -> Self {
        let mut coordinator =
            Self::new_at_unix(target_count, target_count, release_age_reference_unix);
        coordinator.root_index = root_index;
        coordinator.union = Some(WorkspaceUnionState::new(target_count));
        coordinator
    }

    #[cfg(test)]
    fn with_union_allocator_trim(mut self, trim: AllocatorTrim) -> Self {
        if let Some(union) = self.union.as_mut() {
            union.trim_allocator = trim;
        }
        self
    }

    async fn enter(self: &Arc<Self>, index: usize) -> Arc<WorkspaceResolutionTask> {
        let reserved_permit = if self.root_index == Some(index) {
            self.reserved_root_permit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        } else {
            None
        };
        let resolution_permit = match reserved_permit {
            Some(permit) => permit,
            None => Arc::clone(&self.resolution_permits)
                .acquire_owned()
                .await
                .expect("workspace resolution semaphore must outlive target tasks"),
        };
        Arc::new(WorkspaceResolutionTask {
            coordinator: Arc::clone(self),
            index,
            resolution_permit: std::sync::Mutex::new(Some(resolution_permit)),
            resolution_finished: std::sync::atomic::AtomicBool::new(false),
            commit_entered: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn fetch_overlap_hub_for_key(
        &self,
        route_key: lpm_registry::WorkspaceResolutionKey,
    ) -> Arc<super::fetch_overlap::WorkspaceFetchOverlapHub> {
        let mut hubs = self
            .fetch_overlap_hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(hubs.entry(route_key).or_insert_with(|| {
            Arc::new(super::fetch_overlap::WorkspaceFetchOverlapHub::new(
                super::max_concurrent_downloads(),
            ))
        }))
    }

    #[cfg(test)]
    fn fetch_overlap_hub(&self) -> Arc<super::fetch_overlap::WorkspaceFetchOverlapHub> {
        let default_key = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct)
            .workspace_resolution_key()
            .expect("default route table always has a workspace resolution key");
        self.fetch_overlap_hub_for_key(default_key)
    }

    fn publish_root_providers(&self, snapshot: RootProviderSnapshot) {
        self.root_provider_state.publish(snapshot);
    }

    /// Keeps `error`, from the importer at `index`, as the failure the
    /// workspace install reports: the first to arrive, unless this importer
    /// is the one that failed first. A sibling that only stopped because of
    /// it can finish sooner, and its error must not hide the cause.
    pub(super) fn keep_failure(&self, kept: &mut Option<LpmError>, index: usize, error: LpmError) {
        if kept.is_none() || self.first_failure.get() == Some(&index) {
            *kept = Some(error);
        }
    }

    /// Records that the importer at `index` failed, as the first failure
    /// unless another came before it, and wakes every importer waiting on
    /// the union or the root's peer providers it will never deliver.
    fn importer_failed(&self, index: usize) {
        let _ = self.first_failure.set(index);
        self.fail_union();
        if self.root_index == Some(index) && !self.root_provider_state.has_snapshot() {
            self.root_provider_state.fail();
        }
    }

    fn fail_union(&self) {
        let Some(union) = self.union.as_ref() else {
            return;
        };
        let mut results = union
            .results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for result in results.iter_mut() {
            if result.is_none() {
                *result = Some(WorkspaceUnionResult::AnotherImporterFailed);
            }
        }
        union.ready.notify_waiters();
    }

    async fn wait_for_root_providers(&self) -> Result<Option<Arc<RootProviderSnapshot>>, LpmError> {
        if self.root_index.is_none() {
            return Ok(None);
        }
        self.root_provider_state.wait().await.map(Some)
    }

    #[cfg(test)]
    fn fetch_overlap_hub_initialized(&self) -> bool {
        !self
            .fetch_overlap_hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}

/// Returns freed memory to the system after a phase.
type AllocatorTrim = Arc<dyn Fn() + Send + Sync>;

struct WorkspaceUnionState {
    requests: std::sync::Mutex<Vec<Option<WorkspaceUnionRequest>>>,
    results: std::sync::Mutex<Vec<Option<WorkspaceUnionResult>>>,
    submitted: std::sync::atomic::AtomicUsize,
    ready: Notify,
    trim_allocator: AllocatorTrim,
}

#[derive(Debug, Eq, Hash, PartialEq)]
struct WorkspaceUnionGroupKey {
    overrides: String,
    local_override_targets: Vec<(String, String, String, PathBuf, bool)>,
    policy: String,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    npm_fanout: usize,
    route: lpm_registry::WorkspaceResolutionKey,
    target_platform: lpm_common::platform::TargetPlatform,
}

static ALLOCATOR_TRIMMER: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>> =
    std::sync::OnceLock::new();

pub fn register_allocator_trimmer(trimmer: fn()) {
    let _ = ALLOCATOR_TRIMMER.set(Arc::new(trimmer));
}

pub(super) fn trim_allocator_now() {
    if let Some(trim) = ALLOCATOR_TRIMMER.get() {
        trim();
    }
}

impl WorkspaceUnionState {
    fn new(target_count: usize) -> Self {
        let trim_allocator = ALLOCATOR_TRIMMER
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(|| {}));
        Self {
            requests: std::sync::Mutex::new((0..target_count).map(|_| None).collect()),
            results: std::sync::Mutex::new((0..target_count).map(|_| None).collect()),
            submitted: std::sync::atomic::AtomicUsize::new(0),
            ready: Notify::new(),
            trim_allocator,
        }
    }
}

pub(super) struct WorkspaceUnionRequest {
    pub(super) project_dir: PathBuf,
    pub(super) omit_policy_is_default: bool,
    pub(super) has_patches: bool,
    pub(super) dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    pub(super) client: Arc<lpm_registry::RegistryClient>,
    pub(super) root_dependencies: lpm_resolver::RootDependencies,
    pub(super) overrides: lpm_resolver::OverrideSet,
    pub(super) route_table: lpm_registry::RouteTable,
    pub(super) npm_fanout: usize,
    pub(super) shared_cache: Option<lpm_resolver::SharedCache>,
    pub(super) workspace_members: Option<Arc<super::workspace::WorkspaceMemberIndex>>,
    pub(super) local_override_targets: Vec<super::lockfile::LocalOverrideTarget>,
    pub(super) auto_install_peers: bool,
    pub(super) include_optional_dependencies: bool,
    pub(super) policy: lpm_resolver::ResolverPolicy,
    pub(super) selected_package_tx:
        Option<tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>>,
    pub(super) target_platform: lpm_common::platform::TargetPlatform,
}

enum WorkspaceUnionResult {
    Projected(
        Box<lpm_resolver::ResolveResult>,
        Option<Arc<UnionMetadataRelease>>,
    ),
    Isolated(
        Option<lpm_resolver::WorkspaceUnionStageTiming>,
        Option<Arc<UnionMetadataRelease>>,
    ),
    Failed(lpm_resolver::ResolveError),
    AnotherImporterFailed,
}

pub(super) enum WorkspaceUnionResolution {
    Projected(UnionProjection),
    /// The importer resolves on its own, holding `release` until it's done.
    Isolated {
        timing: Option<lpm_resolver::WorkspaceUnionStageTiming>,
        release: Option<Arc<UnionMetadataRelease>>,
    },
}

/// One importer's share of a workspace union resolution.
pub(super) struct UnionProjection {
    pub(super) result: Box<lpm_resolver::ResolveResult>,
    /// Kept until `result` is gone: the union's package metadata lives as
    /// long as any importer's result.
    pub(super) release: Option<Arc<UnionMetadataRelease>>,
}

/// Shared by every importer of a union, projected or resolving on its own:
/// when the last one drops, every importer is done with resolution, so the
/// shared fact caches go and the allocator is trimmed.
pub(super) struct UnionMetadataRelease {
    coordinator: std::sync::Weak<WorkspaceResolutionCoordinator>,
    trim_allocator: AllocatorTrim,
}

impl Drop for UnionMetadataRelease {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            coordinator.caches.clear_fact_caches();
        }
        (self.trim_allocator)();
    }
}

struct RootProviderState {
    root_providers: OnceLock<Arc<RootProviderSnapshot>>,
    root_providers_ready: Notify,
    root_provider_failed: std::sync::atomic::AtomicBool,
}

impl RootProviderState {
    fn new() -> Self {
        Self {
            root_providers: OnceLock::new(),
            root_providers_ready: Notify::new(),
            root_provider_failed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn publish(&self, snapshot: RootProviderSnapshot) {
        if self.root_providers.set(Arc::new(snapshot)).is_ok() {
            self.root_providers_ready.notify_waiters();
        }
    }

    async fn wait(&self) -> Result<Arc<RootProviderSnapshot>, LpmError> {
        loop {
            if let Some(snapshot) = self.root_providers.get() {
                return Ok(Arc::clone(snapshot));
            }
            if self
                .root_provider_failed
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Err(LpmError::Internal(
                    "workspace root resolution failed before peer providers were available"
                        .to_string(),
                ));
            }
            let notified = self.root_providers_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.root_providers.get().is_some()
                || self
                    .root_provider_failed
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                continue;
            }
            notified.await;
        }
    }

    fn fail(&self) {
        self.root_provider_failed
            .store(true, std::sync::atomic::Ordering::Release);
        self.root_providers_ready.notify_waiters();
    }

    fn has_snapshot(&self) -> bool {
        self.root_providers.get().is_some()
    }
}

pub(super) struct WorkspaceRootProviderCoordinator {
    state: RootProviderState,
    caches: PartitionedWorkspaceCaches,
    release_age_reference_unix: i64,
}

impl WorkspaceRootProviderCoordinator {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::new_at_unix(current_unix_timestamp())
    }

    pub(super) fn new_at_unix(release_age_reference_unix: i64) -> Self {
        Self {
            state: RootProviderState::new(),
            caches: PartitionedWorkspaceCaches::default(),
            release_age_reference_unix,
        }
    }

    fn publish(&self, snapshot: RootProviderSnapshot) {
        self.state.publish(snapshot);
    }

    async fn wait(&self) -> Result<Arc<RootProviderSnapshot>, LpmError> {
        self.state.wait().await
    }

    fn fail(&self) {
        self.state.fail();
    }

    fn has_snapshot(&self) -> bool {
        self.state.has_snapshot()
    }
}

#[derive(Default)]
struct TargetCompletion {
    done: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl TargetCompletion {
    async fn wait(&self) {
        loop {
            if self.done.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.done.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn finish(&self) {
        self.done.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }
}

struct WorkspaceResolutionTask {
    coordinator: Arc<WorkspaceResolutionCoordinator>,
    index: usize,
    resolution_permit: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    resolution_finished: std::sync::atomic::AtomicBool,
    commit_entered: std::sync::atomic::AtomicBool,
}

impl WorkspaceResolutionTask {
    fn is_root(&self) -> bool {
        self.coordinator.root_index == Some(self.index)
    }

    fn finish_resolution(&self) {
        if self
            .resolution_finished
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        self.resolution_permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    fn enter_commit(&self) -> u128 {
        if self
            .commit_entered
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return 0;
        }

        self.finish_resolution();
        self.coordinator.materialized[self.index].finish();
        0
    }

    async fn wait_for_materialization(&self) -> u128 {
        let wait_started = std::time::Instant::now();
        if let Some(previous) = self.index.checked_sub(1) {
            self.coordinator.materialized[previous].wait().await;
        }
        wait_started.elapsed().as_millis()
    }
}

tokio::task_local! {
    static ACTIVE_TASK: Arc<WorkspaceResolutionTask>;
    static ACTIVE_ROOT_PROVIDER_TASK: Arc<WorkspaceRootProviderTask>;
}

struct WorkspaceRootProviderTask {
    coordinator: Arc<WorkspaceRootProviderCoordinator>,
    is_root: bool,
}

pub(super) async fn scope<F, T, E>(
    coordinator: Arc<WorkspaceResolutionCoordinator>,
    index: usize,
    future: F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let task = coordinator.enter(index).await;
    let result = ACTIVE_TASK.scope(Arc::clone(&task), future).await;
    if result.is_ok() {
        // An importer that was already up to date returns without entering
        // commit, and the importer ordered after it waits for that commit.
        task.enter_commit();
        if task.is_root() && !task.coordinator.root_provider_state.has_snapshot() {
            task.coordinator.root_provider_state.fail();
        }
    } else {
        task.finish_resolution();
        task.coordinator.importer_failed(task.index);
    }
    result
}

/// The importers of one workspace install that run at once, each task known
/// by its importer, so a task that panicked is reported as its importer's
/// failure: recorded with its resolution coordinator as that importer's own
/// error would be, which wakes the importers waiting on it, and returned
/// like one, so the scheduler keeps it by the same rule as any failure.
pub(super) struct ImporterTasks<T> {
    tasks: tokio::task::JoinSet<(usize, Result<T, LpmError>)>,
    importers: HashMap<tokio::task::Id, SpawnedImporter>,
}

struct SpawnedImporter {
    index: usize,
    resolution: Option<(Arc<WorkspaceResolutionCoordinator>, usize)>,
}

impl<T: Send + 'static> ImporterTasks<T> {
    pub(super) fn new() -> Self {
        Self {
            tasks: tokio::task::JoinSet::new(),
            importers: HashMap::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.tasks.len()
    }

    pub(super) fn abort_all(&mut self) {
        self.tasks.abort_all();
    }

    /// Runs `install` for the importer at `index`. `resolution` is the
    /// coordinator its install runs under and its index there, if any.
    pub(super) fn spawn<F>(
        &mut self,
        index: usize,
        resolution: Option<(Arc<WorkspaceResolutionCoordinator>, usize)>,
        install: F,
    ) where
        F: Future<Output = Result<T, LpmError>> + Send + 'static,
    {
        let task = self.tasks.spawn(async move { (index, install.await) });
        self.importers
            .insert(task.id(), SpawnedImporter { index, resolution });
    }

    /// The next importer to finish and its result, or `None` once none is
    /// left. Aborted tasks are skipped.
    pub(super) async fn join_next(&mut self) -> Option<(usize, Result<T, LpmError>)> {
        loop {
            match self.tasks.join_next_with_id().await? {
                Ok((id, finished)) => {
                    self.importers.remove(&id);
                    return Some(finished);
                }
                Err(join_error) => {
                    let importer = self.importers.remove(&join_error.id());
                    if join_error.is_cancelled() {
                        continue;
                    }
                    let importer =
                        importer.expect("every importer task is recorded when it is spawned");
                    if let Some((coordinator, task_index)) = &importer.resolution {
                        coordinator.importer_failed(*task_index);
                    }
                    return Some((
                        importer.index,
                        Err(LpmError::Internal(format!(
                            "workspace install worker failed: {join_error}"
                        ))),
                    ));
                }
            }
        }
    }
}

pub(super) async fn root_provider_scope<F, T, E>(
    coordinator: Arc<WorkspaceRootProviderCoordinator>,
    is_root: bool,
    future: F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let task = Arc::new(WorkspaceRootProviderTask {
        coordinator,
        is_root,
    });
    let result = ACTIVE_ROOT_PROVIDER_TASK
        .scope(Arc::clone(&task), future)
        .await;
    if task.is_root && !task.coordinator.has_snapshot() {
        task.coordinator.fail();
    }
    result
}

pub(super) fn active() -> bool {
    ACTIVE_TASK.try_with(|_| ()).is_ok() || ACTIVE_ROOT_PROVIDER_TASK.try_with(|_| ()).is_ok()
}

pub(super) fn union_active() -> bool {
    ACTIVE_TASK
        .try_with(|task| task.coordinator.union.is_some())
        .unwrap_or(false)
}

pub(super) fn should_emit_human_override_warning(message: &str) -> bool {
    ACTIVE_TASK
        .try_with(|task| {
            task.coordinator
                .warned_override_messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(message.to_owned())
        })
        .unwrap_or(true)
}

pub(super) fn root_provider_coordination_active() -> bool {
    ACTIVE_TASK
        .try_with(|task| task.coordinator.root_index.is_some())
        .unwrap_or(false)
        || ACTIVE_ROOT_PROVIDER_TASK.try_with(|_| ()).is_ok()
}

pub(super) async fn coalesce_incremental_delta_resolve<F, Fut>(
    key: Option<IncrementalDeltaKey>,
    resolve: F,
) -> Result<Arc<lpm_resolver::ResolveResult>, ()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<lpm_resolver::ResolveResult, ()>>,
{
    let Some(key) = key else {
        return resolve().await.map(Arc::new);
    };
    let Ok(coordinator) = ACTIVE_TASK.try_with(|task| Arc::clone(&task.coordinator)) else {
        return resolve().await.map(Arc::new);
    };
    coordinator
        .delta_resolve_flight
        .run(key, || async move { resolve().await.map(Arc::new) })
        .await
        .map(|coordinated| coordinated.value)
}

pub(super) fn root_provider_snapshot_required() -> bool {
    ACTIVE_TASK
        .try_with(|task| task.is_root() && !task.coordinator.root_provider_state.has_snapshot())
        .or_else(|_| {
            ACTIVE_ROOT_PROVIDER_TASK
                .try_with(|task| task.is_root && !task.coordinator.has_snapshot())
        })
        .unwrap_or(false)
}

pub(super) fn current_unix_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

pub(super) fn release_age_reference_unix() -> Option<i64> {
    ACTIVE_TASK
        .try_with(|task| task.coordinator.release_age_reference_unix)
        .or_else(|_| {
            ACTIVE_ROOT_PROVIDER_TASK.try_with(|task| task.coordinator.release_age_reference_unix)
        })
        .ok()
}

pub(super) fn fetch_overlap_hub_for_route(
    route_table: &lpm_registry::RouteTable,
) -> Option<Arc<super::fetch_overlap::WorkspaceFetchOverlapHub>> {
    let route_key = route_table.workspace_resolution_key()?;
    ACTIVE_TASK
        .try_with(|task| task.coordinator.fetch_overlap_hub_for_key(route_key))
        .ok()
}

/// Whether [`fetch_overlap_hub_for_route`] would hand a hub to an importer
/// on `route_table`, without starting one.
pub(super) fn fetch_overlap_hub_available(route_table: &lpm_registry::RouteTable) -> bool {
    route_table.workspace_resolution_key().is_some() && ACTIVE_TASK.try_with(|_| ()).is_ok()
}

pub(super) fn shared_route_client_for(
    client: &lpm_registry::RegistryClient,
    route_key: lpm_registry::WorkspaceResolutionKey,
    tls: &lpm_registry::TlsOverrides,
    eager_origins: &[lpm_registry::OriginKey],
    npmrc: Arc<lpm_registry::NpmrcConfig>,
) -> Result<lpm_registry::RegistryClient, LpmError> {
    if let Ok(result) = ACTIVE_TASK.try_with(|task| {
        task.coordinator.caches.shared_route_client_for(
            client,
            route_key.clone(),
            tls,
            eager_origins,
            Arc::clone(&npmrc),
        )
    }) {
        return result;
    }
    if let Ok(result) = ACTIVE_ROOT_PROVIDER_TASK.try_with(|task| {
        task.coordinator.caches.shared_route_client_for(
            client,
            route_key,
            tls,
            eager_origins,
            Arc::clone(&npmrc),
        )
    }) {
        return result;
    }
    Ok(client
        .clone_with_config()
        .with_tls_overrides_for(tls, eager_origins)?
        .with_npmrc_config(npmrc))
}

pub(super) fn resolver_fact_cache_for_importer(
    route_table: &lpm_registry::RouteTable,
) -> Option<lpm_resolver::SharedCache> {
    if !matches!(route_table.mode(), lpm_registry::RouteMode::Direct) {
        return None;
    }
    let route_key = route_table.workspace_resolution_key()?;

    ACTIVE_TASK
        .try_with(|task| task.coordinator.caches.fact_cache_for(&route_key))
        .or_else(|_| {
            ACTIVE_ROOT_PROVIDER_TASK
                .try_with(|task| task.coordinator.caches.fact_cache_for(&route_key))
        })
        .ok()
}

pub(super) fn resolver_metadata_concurrency_for_importer(
    route_table: &lpm_registry::RouteTable,
    requested_fanout: usize,
) -> Option<lpm_resolver::SharedMetadataConcurrency> {
    if !matches!(route_table.mode(), lpm_registry::RouteMode::Direct) {
        return None;
    }
    let route_key = route_table.workspace_resolution_key()?;

    ACTIVE_TASK
        .try_with(|task| {
            task.coordinator
                .caches
                .metadata_concurrency_for(&route_key, requested_fanout)
        })
        .or_else(|_| {
            ACTIVE_ROOT_PROVIDER_TASK.try_with(|task| {
                task.coordinator
                    .caches
                    .metadata_concurrency_for(&route_key, requested_fanout)
            })
        })
        .ok()
        .flatten()
}

pub(super) async fn resolve_workspace_union(
    request: WorkspaceUnionRequest,
) -> Result<WorkspaceUnionResolution, LpmError> {
    let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) else {
        return Ok(WorkspaceUnionResolution::Isolated {
            timing: None,
            release: None,
        });
    };
    let Some(union) = task.coordinator.union.as_ref() else {
        return Ok(WorkspaceUnionResolution::Isolated {
            timing: None,
            release: None,
        });
    };

    {
        let mut requests = union
            .requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if requests[task.index].replace(request).is_some() {
            return Err(LpmError::Internal(
                "workspace importer submitted resolver input more than once".to_string(),
            ));
        }
    }
    let submitted = union
        .submitted
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        .saturating_add(1);
    if submitted == task.coordinator.target_count {
        resolve_submitted_workspace_unions(&task.coordinator).await;
    } else {
        loop {
            let notified = union.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if union
                .results
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)[task.index]
                .is_some()
            {
                break;
            }
            notified.await;
        }
    }

    let result = union
        .results
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[task.index]
        .take()
        .ok_or_else(|| {
            LpmError::Internal("workspace union resolver completed without a result".to_string())
        })?;
    match result {
        WorkspaceUnionResult::Projected(result, release) => {
            Ok(WorkspaceUnionResolution::Projected(UnionProjection {
                result,
                release,
            }))
        }
        WorkspaceUnionResult::Isolated(timing, release) => {
            Ok(WorkspaceUnionResolution::Isolated { timing, release })
        }
        WorkspaceUnionResult::Failed(error) => {
            Err(crate::resolver_error::resolver_error_to_lpm(error))
        }
        WorkspaceUnionResult::AnotherImporterFailed => Err(LpmError::Internal(
            "another workspace importer failed before union resolution completed".to_string(),
        )),
    }
}

async fn resolve_submitted_workspace_unions(coordinator: &Arc<WorkspaceResolutionCoordinator>) {
    let Some(union) = coordinator.union.as_ref() else {
        return;
    };
    let requests = {
        let mut requests = union
            .requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *requests)
    };
    let Some(mut requests) = requests.into_iter().collect::<Option<Vec<_>>>() else {
        let error = lpm_resolver::ResolveError::Internal(
            "workspace union resolver started before every importer submitted input".to_string(),
        );
        *union
            .results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (0..coordinator.target_count)
            .map(|_| Some(WorkspaceUnionResult::Failed(error.clone())))
            .collect();
        union.ready.notify_waiters();
        return;
    };
    let mut groups = Vec::<(Option<lpm_registry::WorkspaceResolutionKey>, Vec<usize>)>::new();
    let mut group_positions =
        HashMap::<WorkspaceUnionGroupKey, usize>::with_capacity(requests.len());
    for (index, request) in requests.iter().enumerate() {
        let Some(route_key) = request.route_table.workspace_resolution_key() else {
            tracing::debug!(
                importer_index = index,
                reason = "route-key-unavailable",
                "workspace union resolution retained isolated importer"
            );
            groups.push((None, vec![index]));
            continue;
        };
        let mut local_override_targets: Vec<(String, String, String, PathBuf, bool)> = request
            .local_override_targets
            .iter()
            .map(|target| {
                (
                    target.selector_key.clone(),
                    target.name.clone(),
                    target.version.clone(),
                    target.dir.clone(),
                    target.is_link,
                )
            })
            .collect();
        local_override_targets.sort_unstable();
        let key = WorkspaceUnionGroupKey {
            overrides: request.overrides.fingerprint().to_string(),
            local_override_targets,
            policy: request.policy.workspace_resolution_key(),
            auto_install_peers: request.auto_install_peers,
            include_optional_dependencies: request.include_optional_dependencies,
            npm_fanout: request.npm_fanout,
            route: route_key.clone(),
            target_platform: request.target_platform,
        };
        if let Some(position) = group_positions.get(&key).copied() {
            groups[position].1.push(index);
        } else {
            group_positions.insert(key, groups.len());
            groups.push((Some(route_key), vec![index]));
        }
    }

    let mut results = (0..requests.len())
        .map(|_| Some(WorkspaceUnionResult::Isolated(None, None)))
        .collect::<Vec<_>>();
    let total_groups = groups.len();
    let total_requests = requests.len();
    for (route_key, indices) in groups {
        if indices.len() < 2 {
            if let Some(importer_index) = indices.first().copied() {
                tracing::debug!(
                    importer_index,
                    reason = "singleton-equivalence-group",
                    "workspace union resolution retained isolated importer"
                );
            }
            continue;
        }
        let Some(route_key) = route_key else {
            continue;
        };
        if requests[indices[0]].policy.resolution_mode() != lpm_resolver::ResolutionMode::Highest {
            for &importer_index in &indices {
                tracing::debug!(
                    importer_index,
                    reason = "non-highest-resolution-mode",
                    "workspace union resolution retained isolated importer"
                );
            }
            continue;
        }
        let roots = indices
            .iter()
            .map(|index| {
                std::mem::replace(
                    &mut requests[*index].root_dependencies,
                    lpm_resolver::RootDependencies::required(HashMap::new()),
                )
            })
            .collect::<Vec<_>>();
        let policy_allows_locked_donors: Vec<bool> = indices
            .iter()
            .map(|&index| {
                let req = &requests[index];
                !req.policy.has_time_cutoff()
                    && !req.policy.requires_trust_history()
                    && !req.policy.has_package_extensions()
                    && req.overrides.is_empty()
            })
            .collect();
        let policies = indices
            .iter()
            .map(|index| std::mem::take(&mut requests[*index].policy))
            .collect::<Vec<_>>();
        let union_selected_tx = indices
            .iter()
            .all(|index| requests[*index].selected_package_tx.is_some())
            .then(|| requests[indices[0]].selected_package_tx.take())
            .flatten();
        let first = &mut requests[indices[0]];
        let fact_cache = coordinator.caches.fact_cache_for(&route_key);
        let metadata_concurrency = coordinator
            .caches
            .metadata_concurrency_for(&route_key, first.npm_fanout);
        // The union resolver already deduplicates compact ManifestCore facts
        // through shared_cache + partitioned fact_cache; disable the command-wide
        // full-packument memory cache during union resolve so 1,400+ full
        // packuments aren't deep-cloned into resident memory.
        let union_client = Arc::new(
            first
                .client
                .clone_with_config()
                .without_metadata_memory_cache(),
        );
        let union_shared_cache = first.shared_cache.take().unwrap_or_else(|| {
            let cache = Arc::new(dashmap::DashMap::new());
            if let Some(index) = first.workspace_members.as_ref() {
                index.seed_resolver_cache(&cache, &first.overrides);
            }
            if !first.local_override_targets.is_empty() {
                super::workspace::seed_local_override_targets_into_cache(
                    &cache,
                    &first.local_override_targets,
                    &first.overrides,
                );
            }
            cache
        });
        let group_target_platform = first.target_platform;
        let resolved = lpm_common::platform::scope_target_platform(
            group_target_platform,
            lpm_resolver::resolve_greedy_fused_workspace_with_cache_options_policy_and_selected_events(
                union_client,
                roots,
                first.overrides.clone(),
                first.route_table.clone(),
                first.npm_fanout,
                union_shared_cache,
                first.auto_install_peers,
                first.include_optional_dependencies,
                policies,
                union_selected_tx,
                Some(fact_cache),
                metadata_concurrency,
            ),
        )
        .await;
        match resolved {
            Ok(lpm_resolver::WorkspaceResolveOutcome::Projected {
                results: mut projected,
                timing,
            }) => {
                let ws_root_opt = super::workspace_materialization::current()
                    .and_then(|m| m.workspace_root().map(Path::to_path_buf))
                    .or_else(super::workspace_lockfile::active_workspace_root);
                let policy_batch =
                    super::setup::WorkspaceDedupePolicyBatch::load(ws_root_opt.as_deref());
                let dedupe_eligible: Vec<bool> = indices
                    .iter()
                    .map(|&index| {
                        let req = &requests[index];
                        req.omit_policy_is_default
                            && !req.has_patches
                            && policy_batch.member_dedupe_eligible(&req.project_dir)
                    })
                    .collect();
                let locked_donor_eligible: Vec<bool> = dedupe_eligible
                    .iter()
                    .zip(policy_allows_locked_donors.iter())
                    .map(|(&elig, &policy_ok)| elig && policy_ok)
                    .collect();
                let exclude_dirs: Vec<&Path> = indices
                    .iter()
                    .map(|&index| requests[index].project_dir.as_path())
                    .collect();
                let first_req = &requests[indices[0]];
                lpm_common::platform::scope_target_platform(group_target_platform, async {
                    dedupe_projected_importers_with_locked_siblings(
                        &mut projected,
                        &dedupe_eligible,
                        &locked_donor_eligible,
                        ws_root_opt.as_deref(),
                        &exclude_dirs,
                        &first_req.route_table,
                        first_req.client.as_ref(),
                    );
                })
                .await;
                let projected_count = projected.iter().filter(|result| result.is_some()).count();
                if let Some(materialization) = super::workspace_materialization::current() {
                    let union_candidates =
                        lpm_common::platform::scope_target_platform(group_target_platform, async {
                            let mut seen_union_sris = std::collections::HashSet::new();
                            projected
                                .iter()
                                .flatten()
                                .flat_map(|result| result.packages.iter())
                                .filter(|package| {
                                    package
                                        .platform
                                        .as_ref()
                                        .is_none_or(lpm_resolver::is_platform_compatible)
                                })
                                .filter_map(|package| package.integrity.as_deref())
                                .filter(|sri| !sri.is_empty() && seen_union_sris.insert(*sri))
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .await;
                    materialization.publish_union_object_candidates(union_candidates);
                    if total_groups == 1
                        && projected_count == total_requests
                        && projected_count >= 2
                        && indices.iter().all(|&index| {
                            requests[index].omit_policy_is_default && !requests[index].has_patches
                        })
                        && let Some(ws_root) = materialization.workspace_root()
                        && policy_batch.workspace_dedupe_enabled()
                    {
                        let importer_refs: Vec<(&Path, &lpm_resolver::ResolveResult)> = indices
                            .iter()
                            .zip(projected.iter())
                            .filter_map(|(&index, result)| {
                                result
                                    .as_ref()
                                    .map(|res| (requests[index].project_dir.as_path(), res))
                            })
                            .collect();
                        let first_req = &requests[indices[0]];
                        let index = lpm_common::platform::scope_target_platform(
                            group_target_platform,
                            async {
                                super::optional_peer_unification::WorkspaceOptionalPeerIndex::from_resolved_importers(
                                    &importer_refs,
                                    &first_req.route_table,
                                    first_req.client.as_ref(),
                                    ws_root,
                                    &first_req.dependency_engine_policy,
                                )
                            },
                        )
                        .await;
                        if let Some(index) = index {
                            materialization.publish_optional_peer_index(index);
                        }
                    }
                }
                tracing::debug!(
                    importers = projected.len(),
                    projected = projected_count,
                    "workspace union resolution completed"
                );
                if projected_count == 0 {
                    results[indices[0]] = Some(WorkspaceUnionResult::Isolated(Some(timing), None));
                }
                for (index, projection) in indices.into_iter().zip(projected) {
                    if let Some(projection) = projection {
                        results[index] =
                            Some(WorkspaceUnionResult::Projected(Box::new(projection), None));
                    }
                }
            }
            Ok(lpm_resolver::WorkspaceResolveOutcome::RequiresIsolatedResolution) => {
                tracing::debug!(
                    importers = indices.len(),
                    reason = "resolver-group-ineligible",
                    "workspace union resolution retained isolated importer fallbacks"
                );
            }
            Err(error) => {
                for index in indices {
                    results[index] = Some(WorkspaceUnionResult::Failed(error.clone()));
                }
            }
        }
    }

    let all_projected = results
        .iter()
        .all(|result| matches!(result, Some(WorkspaceUnionResult::Projected(..))));
    for request in &requests {
        request.client.clear_metadata_memory_cache();
    }
    drop(requests);
    if all_projected {
        coordinator.caches.clear_fact_caches();
    }
    let release = Arc::new(UnionMetadataRelease {
        coordinator: Arc::downgrade(coordinator),
        trim_allocator: Arc::clone(&union.trim_allocator),
    });
    for result in &mut results {
        if let Some(
            WorkspaceUnionResult::Projected(_, slot) | WorkspaceUnionResult::Isolated(_, slot),
        ) = result
        {
            *slot = Some(Arc::clone(&release));
        }
    }
    *union
        .results
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = results;
    union.ready.notify_waiters();
}

pub(super) fn dedupe_single_importer_against_locked_siblings(
    result: &mut lpm_resolver::ResolveResult,
    workspace_root: &Path,
    project_dir: &Path,
    route_table: &lpm_registry::RouteTable,
    registry_client: &lpm_registry::RegistryClient,
) {
    let mut single = [Some(std::mem::replace(
        result,
        lpm_resolver::ResolveResult {
            packages: Vec::new(),
            cache: Arc::new(HashMap::new()),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::new(),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        },
    ))];
    dedupe_projected_importers_with_locked_siblings(
        &mut single,
        &[true],
        &[true],
        Some(workspace_root),
        &[project_dir],
        route_table,
        registry_client,
    );
    if let Some(updated) = single[0].take() {
        *result = updated;
    }
}

fn importers_have_borrowable_optional_peers(
    projected: &[Option<lpm_resolver::ResolveResult>],
    eligible: &[bool],
) -> bool {
    projected.iter().zip(eligible.iter()).any(|(slot, &elig)| {
        if !elig {
            return false;
        }
        let Some(res) = slot.as_ref() else {
            return false;
        };
        res.packages.iter().any(|pkg| {
            let key = lpm_resolver::CanonicalKey::from(&pkg.package);
            let ver = pkg.version.to_string();
            res.cache
                .get(&key)
                .and_then(|info| info.peer_dependencies(&ver))
                .is_some_and(|mut peers| {
                    peers.any(|p| p.optional && !pkg.peer_targets.contains_key(p.name))
                })
        })
    })
}

fn dedupe_projected_importers_with_locked_siblings(
    projected: &mut [Option<lpm_resolver::ResolveResult>],
    eligible: &[bool],
    locked_donor_eligible: &[bool],
    workspace_root: Option<&Path>,
    exclude_dirs: &[&Path],
    route_table: &lpm_registry::RouteTable,
    registry_client: &lpm_registry::RegistryClient,
) {
    if !eligible.iter().any(|&e| e) {
        return;
    }
    // Pre-check before reading or converting locked sibling rows: skip donor
    // loading entirely when no locked-donor-eligible mutable target has an
    // unbound optional peer that could possibly be borrowed.
    let all_locked_eligible = eligible == locked_donor_eligible;
    let can_borrow_live =
        projected.len() >= 2 && importers_have_borrowable_optional_peers(projected, eligible);
    if !all_locked_eligible && can_borrow_live {
        lpm_resolver::dedupe_peer_dependents_across_importers(projected, eligible);
    }
    let can_borrow_locked =
        importers_have_borrowable_optional_peers(projected, locked_donor_eligible);
    let locked_donors = if can_borrow_locked {
        workspace_root
            .map(|ws_root| {
                load_locked_workspace_sibling_donors(
                    ws_root,
                    exclude_dirs,
                    route_table,
                    registry_client,
                    projected,
                    locked_donor_eligible,
                )
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if locked_donors.is_empty() {
        if all_locked_eligible && can_borrow_live {
            lpm_resolver::dedupe_peer_dependents_across_importers(projected, eligible);
        }
        return;
    }
    let mutable_count = projected.len();
    let mut combined: Vec<Option<lpm_resolver::ResolveResult>> =
        Vec::with_capacity(mutable_count + locked_donors.len());
    let mut combined_eligible: Vec<bool> = Vec::with_capacity(mutable_count + locked_donors.len());
    for (slot, &elig) in projected.iter_mut().zip(locked_donor_eligible.iter()) {
        combined.push(slot.take());
        combined_eligible.push(elig);
    }
    for donor in locked_donors {
        combined.push(Some(donor));
        combined_eligible.push(true);
    }
    lpm_resolver::dedupe_peer_dependents_across_importers_with_readonly_tail(
        &mut combined,
        &combined_eligible,
        mutable_count,
    );
    for (slot, updated) in projected
        .iter_mut()
        .zip(combined.into_iter().take(mutable_count))
    {
        *slot = updated;
    }
}

fn load_locked_workspace_sibling_donors(
    workspace_root: &Path,
    exclude_dirs: &[&Path],
    route_table: &lpm_registry::RouteTable,
    registry_client: &lpm_registry::RegistryClient,
    projected: &[Option<lpm_resolver::ResolveResult>],
    locked_donor_eligible: &[bool],
) -> Vec<lpm_resolver::ResolveResult> {
    type LockfileStamp = (u64, u128);
    type LockedDonorList = Arc<Vec<(String, Arc<lpm_resolver::ResolveResult>)>>;
    type LockedDonorEntry = (LockfileStamp, LockedDonorList);
    struct LockedDonorCache(std::sync::Mutex<HashMap<String, LockedDonorEntry>>);

    let canon_root =
        std::fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let excluded_importers: HashSet<String> = exclude_dirs
        .iter()
        .filter_map(|dir| {
            let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| (*dir).to_path_buf());
            let rel = canon_dir
                .strip_prefix(&canon_root)
                .or_else(|_| dir.strip_prefix(workspace_root))
                .ok()?;
            let key = rel.to_string_lossy().replace('\\', "/");
            Some(if key.is_empty() { ".".to_string() } else { key })
        })
        .collect();

    let lockfile_path = workspace_root.join(lpm_lockfile::LOCKFILE_NAME);
    let build_all_donors = || -> Vec<(String, Arc<lpm_resolver::ResolveResult>)> {
        // Read the full workspace union lockfile directly (not `workspace_lockfile::
        // read_full_shared`, which projects only the active single importer).
        let Ok(lockfile) = lpm_lockfile::Lockfile::read_shared(&lockfile_path) else {
            return Vec::new();
        };
        if !lockfile.has_workspace_projections() || lockfile.importers.is_empty() {
            return Vec::new();
        }
        // Verify locked siblings still belong to the active workspace so stale
        // deleted importers never donate packages.
        let active_importers: Option<HashSet<String>> =
            crate::workspace_discovery_cache::discover_workspace(workspace_root)
                .ok()
                .flatten()
                .map(|ws| {
                    let mut set = HashSet::with_capacity(ws.members.len() + 1);
                    set.insert(".".to_string());
                    for member in &ws.members {
                        let canon_member = std::fs::canonicalize(&member.path)
                            .unwrap_or_else(|_| member.path.clone());
                        if let Ok(rel) = canon_member
                            .strip_prefix(&canon_root)
                            .or_else(|_| member.path.strip_prefix(workspace_root))
                        {
                            let key = rel.to_string_lossy().replace('\\', "/");
                            if !key.is_empty() {
                                set.insert(key);
                            }
                        }
                    }
                    set
                });

        let mut donors = Vec::new();
        for (importer_key, snapshot) in &lockfile.importers {
            if active_importers
                .as_ref()
                .is_some_and(|active| !active.contains(importer_key))
                || snapshot.dedupe_peer_dependents == Some(false)
                || !snapshot.removed_peers.is_empty()
                || !snapshot.patches.is_empty()
                || !snapshot.overrides.is_empty()
                || !snapshot.pnpm_overrides.is_empty()
                || !snapshot.lpm_overrides.is_empty()
                || !snapshot.resolutions.is_empty()
                || snapshot.package_extensions_fingerprint.is_some()
                || snapshot.locked_packages.is_empty()
            {
                continue;
            }
            if let Some(donor) =
                locked_importer_as_donor_result(&lockfile, snapshot, route_table, registry_client)
            {
                donors.push((importer_key.clone(), Arc::new(donor)));
            }
        }
        donors
    };

    let all_donors: LockedDonorList = if let Some(workspace) =
        crate::workspace_discovery_cache::active_workspace(workspace_root)
    {
        let stamp = std::fs::metadata(&lockfile_path)
            .ok()
            .map_or((0, 0), |meta| {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                (meta.len(), mtime)
            });
        let cache_key = format!(
            "{}\0{}\0{}",
            route_table.routing_fingerprint(),
            registry_client.base_url(),
            registry_client.npm_registry_url(),
        );
        let cache = match crate::workspace_discovery_cache::memoized(&workspace, || {
            Ok::<_, std::convert::Infallible>(LockedDonorCache(std::sync::Mutex::new(
                HashMap::new(),
            )))
        }) {
            Ok(cache) => cache,
            Err(never) => match never {},
        };
        let existing = cache
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cache_key)
            .filter(|(cached_stamp, _)| *cached_stamp == stamp)
            .map(|(_, list)| Arc::clone(list));
        if let Some(cached) = existing {
            cached
        } else {
            let computed = Arc::new(build_all_donors());
            let mut guard = cache
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Evict any prior lockfile stamp in place for this routing key.
            guard.insert(cache_key, (stamp, Arc::clone(&computed)));
            computed
        }
    } else {
        Arc::new(build_all_donors())
    };

    // Expand donor selection to a fixed-point transitive closure: if a kept
    // donor supplies optional peers for `A` (introducing `B`), any donor
    // supplying optional peers for `B` is also retained so filtered/member
    // installs match full workspace peer graphs while still avoiding clones of
    // completely unrelated locked siblings.
    let mut active_coords: HashSet<(String, &lpm_resolver::NpmVersion)> = projected
        .iter()
        .zip(locked_donor_eligible.iter())
        .filter(|&(_, &elig)| elig)
        .filter_map(|(slot, _)| slot.as_ref())
        .flat_map(|res| res.packages.iter())
        .map(|pkg| (pkg.package.canonical_name(), &pkg.version))
        .collect();
    let mut kept_donors = vec![false; all_donors.len()];
    loop {
        let mut added_any = false;
        for (idx, (key, donor)) in all_donors.iter().enumerate() {
            if kept_donors[idx] || excluded_importers.contains(key) {
                continue;
            }
            let supplies_active_optional_peer = donor.packages.iter().any(|pkg| {
                pkg.peers.iter().any(|peer| peer.optional)
                    && active_coords.contains(&(pkg.package.canonical_name(), &pkg.version))
            });
            if supplies_active_optional_peer {
                kept_donors[idx] = true;
                added_any = true;
                for pkg in &donor.packages {
                    active_coords.insert((pkg.package.canonical_name(), &pkg.version));
                }
            }
        }
        if !added_any {
            break;
        }
    }

    all_donors
        .iter()
        .zip(kept_donors)
        .filter(|(_, keep)| *keep)
        .map(|((_, donor), _)| (**donor).clone())
        .collect()
}

fn locked_importer_as_donor_result(
    lockfile: &lpm_lockfile::Lockfile,
    snapshot: &lpm_lockfile::ImporterSnapshot,
    route_table: &lpm_registry::RouteTable,
    registry_client: &lpm_registry::RegistryClient,
) -> Option<lpm_resolver::ResolveResult> {
    let mut rows: Vec<&lpm_lockfile::LockedPackage> =
        Vec::with_capacity(snapshot.locked_packages.len());
    let mut id_map: HashMap<lpm_common::PackageInstanceId, lpm_common::ResolutionNodeId> =
        HashMap::with_capacity(snapshot.locked_packages.len());
    for (idx, pkg_key) in snapshot.locked_packages.iter().enumerate() {
        let lp = lockfile.workspace_packages.get(pkg_key)?;
        // Only pure registry instances whose source matches the target's active
        // registry route can safely donate closures across importers.
        let src = lp.source.as_deref()?;
        if !src.starts_with("registry+") {
            return None;
        }
        let expected_url = super::source_resolution::registry_source_url_for(
            &lp.name,
            route_table,
            registry_client,
        );
        if src != format!("registry+{expected_url}") {
            return None;
        }
        let instance_id = lp.instance_id?;
        rows.push(lp);
        id_map.insert(
            instance_id,
            lpm_common::ResolutionNodeId::new((idx + 1) as u32),
        );
    }

    let mut packages = Vec::with_capacity(rows.len());
    for lp in rows {
        let resolution_id = id_map[&lp.instance_id?];
        let version = lpm_resolver::NpmVersion::parse(&lp.version).ok()?;
        let package = if let Some(rest) = lp.name.strip_prefix("@lpm.dev/") {
            let (owner, name) = rest.split_once('.')?;
            lpm_resolver::ResolverPackage::Lpm {
                owner: owner.to_string(),
                name: name.to_string(),
                context: None,
            }
        } else {
            lpm_resolver::ResolverPackage::Npm {
                name: lp.name.clone(),
                context: None,
            }
        };
        let dependencies: Vec<(String, String)> = lp
            .dependencies
            .iter()
            .filter_map(|entry| {
                let pos = entry.rfind('@')?;
                Some((entry[..pos].to_string(), entry[pos + 1..].to_string()))
            })
            .collect();
        let mut dep_targets = HashMap::with_capacity(lp.dependency_targets.len());
        for (local, tid) in &lp.dependency_targets {
            dep_targets.insert(local.clone(), *id_map.get(tid)?);
        }
        let mut peer_targets = HashMap::with_capacity(lp.peer_targets.len());
        for (local, tid) in &lp.peer_targets {
            peer_targets.insert(local.clone(), *id_map.get(tid)?);
        }
        let peers: Vec<lpm_common::PeerEdge> = lp
            .peer_edges
            .iter()
            .map(|e| {
                lpm_common::PeerEdge::registry(&e.local_name, &e.target_name, &e.target_version)
                    .optional(e.optional)
            })
            .collect();
        let aliases: HashMap<String, String> = lp
            .alias_dependencies
            .iter()
            .map(|[l, t]| (l.clone(), t.clone()))
            .collect();
        let optional_dependencies: HashSet<String> =
            lp.optional_dependencies.iter().cloned().collect();
        let platform =
            (!lp.os.is_empty() || !lp.cpu.is_empty() || !lp.libc.is_empty()).then(|| {
                lpm_resolver::PlatformMeta {
                    os: lp.os.clone(),
                    cpu: lp.cpu.clone(),
                    libc: lp.libc.clone(),
                }
            });
        let signatures = super::manifest::install_registry_signatures(&lp.registry_signatures);
        packages.push(
            lpm_resolver::ResolvedPackage::from_parts(
                resolution_id,
                package,
                version,
                dependencies,
                dep_targets,
                optional_dependencies,
                aliases,
                peers,
                peer_targets,
                lp.tarball.clone(),
                lp.integrity.clone(),
                platform,
                lp.node_engine.clone(),
                lp.optional,
            )
            .with_locked_provenance(signatures, lp.registry_published_at.clone()),
        );
    }

    Some(lpm_resolver::ResolveResult {
        packages,
        cache: Arc::new(HashMap::new()),
        applied_overrides: Vec::new(),
        override_warnings: Vec::new(),
        platform_skipped: 0,
        root_aliases: snapshot
            .root_aliases
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        root_resolutions: HashMap::new(),
        local_override_nodes: HashSet::new(),
        ambient_peer_installs: snapshot.ambient_peer_installs.clone(),
        removed_peers: HashSet::new(),
        peer_conflicts: Vec::new(),
        stage_timing: Default::default(),
    })
}

pub(super) fn finish_resolution() {
    if let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) {
        task.finish_resolution();
    }
}

/// A member's unmet peers and what its own manifest declares, which root
/// provider reconciliation resolves.
pub(super) struct MemberPeerIssues<'a> {
    pub(super) warnings: &'a mut Vec<PeerWarning>,
    pub(super) conflicts: &'a mut Vec<lpm_resolver::PeerConflictReport>,
    /// The names the member's own manifest declares as dependencies, and its
    /// own workspace peers installed from the store.
    pub(super) declared: &'a HashSet<&'a str>,
}

pub(super) async fn reconcile_root_peer_providers(
    project_dir: &Path,
    packages: &mut Vec<InstallPackage>,
    issues: MemberPeerIssues<'_>,
    omit_policy: InstallOmitPolicy,
    root_optional_dependency_names: &HashSet<String>,
    production_dependency_names: &HashSet<String>,
) -> Result<Option<String>, LpmError> {
    if let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) {
        if task.is_root() {
            task.coordinator
                .publish_root_providers(RootProviderSnapshot::new(
                    project_dir,
                    packages.clone(),
                    &root_member_packages(project_dir),
                    omit_policy,
                    root_optional_dependency_names,
                    production_dependency_names,
                ));
            return Ok(None);
        }
        let Some(snapshot) = task.coordinator.wait_for_root_providers().await? else {
            return Ok(None);
        };
        let used_peers = snapshot.reconcile(project_dir, packages, issues);
        return Ok((!used_peers.is_empty()).then(|| {
            snapshot
                .fingerprint_source
                .fingerprint_for_peers(&used_peers)
        }));
    }

    let Ok(task) = ACTIVE_ROOT_PROVIDER_TASK.try_with(Arc::clone) else {
        return Ok(None);
    };
    if task.is_root {
        task.coordinator.publish(RootProviderSnapshot::new(
            project_dir,
            packages.clone(),
            &root_member_packages(project_dir),
            omit_policy,
            root_optional_dependency_names,
            production_dependency_names,
        ));
        return Ok(None);
    }
    let snapshot = task.coordinator.wait().await?;
    let used_peers = snapshot.reconcile(project_dir, packages, issues);
    Ok((!used_peers.is_empty()).then(|| {
        snapshot
            .fingerprint_source
            .fingerprint_for_peers(&used_peers)
    }))
}

pub(super) fn reconcile_ambient_peer_roots(
    packages: &mut [InstallPackage],
    ambient_peer_installs: &mut Vec<String>,
    manifest_dependencies: &HashSet<&str>,
    root_required_peers: &HashSet<&str>,
    member_links: &HashSet<&str>,
) -> Result<(), LpmError> {
    // A dependency's automatic peer never holds a name the project's own
    // package holds, or one it links to a workspace member: that root is the
    // project's own.
    let held: HashSet<String> = packages
        .iter()
        .filter(|package| package.is_direct)
        .filter_map(|package| package.root_link_names.as_ref())
        .flatten()
        .map(String::as_str)
        .filter(|name| manifest_dependencies.contains(name))
        .chain(member_links.iter().copied())
        .map(str::to_string)
        .collect();
    if !held.is_empty() {
        for package in packages.iter_mut().filter(|package| !package.is_direct) {
            if let Some(names) = &mut package.root_link_names {
                names.retain(|name| !held.contains(name));
                if names.is_empty() {
                    package.root_link_names = None;
                }
            }
        }
    }
    let manifest_root_instances = packages
        .iter()
        .filter(|package| {
            package.root_link_names.as_ref().is_some_and(|names| {
                names
                    .iter()
                    .any(|name| manifest_dependencies.contains(name.as_str()))
            })
        })
        .filter_map(|package| package.instance_id)
        .collect::<HashSet<_>>();
    for package in packages.iter() {
        for peer in &package.peers {
            if peer.optional {
                continue;
            }
            let Some(target) = package.peer_targets.get(&peer.local_name) else {
                continue;
            };
            if manifest_root_instances.contains(target)
                && !manifest_dependencies.contains(peer.target_name.as_str())
            {
                ambient_peer_installs.push(peer.target_name.clone());
            }
        }
    }

    let declared_root_links = packages
        .iter()
        .filter_map(|package| package.root_link_names.as_ref())
        .flatten()
        .filter(|name| manifest_dependencies.contains(name.as_str()))
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let mut required_peer_targets: HashSet<String> = packages
        .iter()
        .flat_map(|package| package.peers.iter())
        .filter(|peer| !peer.optional)
        .map(|peer| peer.target_name.clone())
        .collect();
    required_peer_targets.extend(root_required_peers.iter().map(|name| (*name).to_string()));
    let mut dropped_ambient: HashSet<String> = HashSet::new();
    ambient_peer_installs.retain(|name| {
        let keep = !declared_root_links.contains(name.as_str())
            && !member_links.contains(name.as_str())
            && required_peer_targets.contains(name.as_str());
        if !keep
            && !declared_root_links.contains(name.as_str())
            && !member_links.contains(name.as_str())
        {
            dropped_ambient.insert(name.clone());
        }
        keep
    });
    if !dropped_ambient.is_empty() {
        for package in packages.iter_mut().filter(|package| !package.is_direct) {
            if let Some(names) = &mut package.root_link_names {
                names.retain(|name| {
                    manifest_dependencies.contains(name.as_str()) || !dropped_ambient.contains(name)
                });
                if names.is_empty() {
                    package.root_link_names = None;
                }
            }
        }
    }
    ambient_peer_installs.sort_unstable();
    ambient_peer_installs.dedup();

    for ambient in ambient_peer_installs.iter() {
        if packages.iter().any(|package| {
            package
                .root_link_names
                .as_ref()
                .is_some_and(|names| names.iter().any(|name| name == ambient))
        }) {
            continue;
        }

        let mut targets = packages
            .iter()
            .flat_map(|package| {
                package.peers.iter().filter_map(|peer| {
                    (!peer.optional && peer.target_name == *ambient)
                        .then(|| package.peer_targets.get(&peer.local_name).copied())
                        .flatten()
                })
            })
            .collect::<Vec<_>>();
        targets.sort_unstable();
        targets.dedup();
        let [target] = targets.as_slice() else {
            return Err(LpmError::Internal(format!(
                "ambient peer {ambient:?} does not have one exact root provider"
            )));
        };
        let provider = packages
            .iter_mut()
            .find(|package| package.instance_id == Some(*target))
            .ok_or_else(|| {
                LpmError::Internal(format!(
                    "ambient peer {ambient:?} references a missing exact root provider"
                ))
            })?;
        let link_names = provider.root_link_names.get_or_insert_with(Vec::new);
        link_names.push(ambient.clone());
        link_names.sort_unstable();
        link_names.dedup();
    }
    Ok(())
}

pub(super) fn publish_root_peer_providers_for_empty_install(
    project_dir: &Path,
    omit_policy: InstallOmitPolicy,
) {
    if let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) {
        if task.is_root() {
            task.coordinator
                .publish_root_providers(RootProviderSnapshot::new(
                    project_dir,
                    Vec::new(),
                    &[],
                    omit_policy,
                    &HashSet::new(),
                    &HashSet::new(),
                ));
        }
        return;
    }

    if let Ok(task) = ACTIVE_ROOT_PROVIDER_TASK.try_with(Arc::clone)
        && task.is_root
    {
        task.coordinator.publish(RootProviderSnapshot::new(
            project_dir,
            Vec::new(),
            &[],
            omit_policy,
            &HashSet::new(),
            &HashSet::new(),
        ));
    }
}

#[derive(Clone)]
pub(crate) struct RootProviderFingerprintSource {
    direct: Vec<ProviderIdentity>,
    rows: Vec<FingerprintPackage>,
    local: Vec<LocalProviderFingerprint>,
    by_instance: HashMap<lpm_common::PackageInstanceId, usize>,
    by_name_ver: HashMap<(String, String), Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    by_name_ver_source: HashMap<(String, String, String), Vec<usize>>,
    legacy_v2_default: Arc<str>,
    legacy_v2_active: Option<Arc<str>>,
    cache: Arc<std::sync::Mutex<HashMap<BTreeSet<String>, Arc<str>>>>,
}

impl RootProviderFingerprintSource {
    fn new(
        manifest: &[u8],
        direct: Vec<ProviderIdentity>,
        rows: Vec<FingerprintPackage>,
        local: Vec<LocalProviderFingerprint>,
        omit_policy: InstallOmitPolicy,
    ) -> Self {
        let legacy_v2_default = Arc::<str>::from(root_provider_fingerprint(
            manifest,
            &direct,
            &rows,
            &local,
            InstallOmitPolicy::default(),
        ));
        let legacy_v2_active = (omit_policy != InstallOmitPolicy::default()).then(|| {
            Arc::<str>::from(root_provider_fingerprint(
                manifest,
                &direct,
                &rows,
                &local,
                omit_policy,
            ))
        });
        let mut by_instance = HashMap::with_capacity(rows.len());
        let mut by_name_ver: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_name_ver_source: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
        for (idx, row) in rows.iter().enumerate() {
            if let Some(id) = row.instance_id {
                by_instance.insert(id, idx);
            }
            by_name_ver
                .entry((row.name.clone(), row.version.clone()))
                .or_default()
                .push(idx);
            by_name.entry(row.name.clone()).or_default().push(idx);
            by_name_ver_source
                .entry((row.name.clone(), row.version.clone(), row.source.clone()))
                .or_default()
                .push(idx);
        }
        Self {
            direct,
            rows,
            local,
            by_instance,
            by_name_ver,
            by_name,
            by_name_ver_source,
            legacy_v2_default,
            legacy_v2_active,
            cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn fingerprint_for_peers(&self, peer_names: &BTreeSet<String>) -> String {
        self.fingerprint_for_peers_cached(peer_names).to_string()
    }

    fn fingerprint_for_peers_cached(&self, peer_names: &BTreeSet<String>) -> Arc<str> {
        if let Some(cached) = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_names)
            .cloned()
        {
            return cached;
        }

        let mut selected_direct: Vec<&ProviderIdentity> = self
            .direct
            .iter()
            .filter(|provider| peer_names.contains(&provider.name))
            .collect();
        selected_direct.sort_unstable();
        selected_direct.dedup();
        let direct_names: HashSet<&str> = selected_direct
            .iter()
            .map(|provider| provider.name.as_str())
            .collect();

        // Collect the transitive package closure reachable from the selected
        // root peer providers (both direct root deps and peers exposed through
        // root local/workspace deps) so unrelated root deps never perturb a
        // member's fingerprint.
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for provider in &selected_direct {
            if let Some(indices) = self.by_name_ver_source.get(&(
                provider.name.clone(),
                provider.version.clone(),
                provider.source.clone(),
            )) {
                for &idx in indices {
                    if visited.insert(idx) {
                        queue.push_back(idx);
                    }
                }
            }
        }
        for peer_name in peer_names {
            if !direct_names.contains(peer_name.as_str())
                && let Some(indices) = self.by_name.get(peer_name)
            {
                for &idx in indices {
                    if visited.insert(idx) {
                        queue.push_back(idx);
                    }
                }
            }
        }
        while let Some(idx) = queue.pop_front() {
            let row = &self.rows[idx];
            for target_id in row.dependency_targets.values() {
                if let Some(&child) = self.by_instance.get(target_id)
                    && visited.insert(child)
                {
                    queue.push_back(child);
                }
            }
            for target_id in row.peer_targets.values() {
                if let Some(&child) = self.by_instance.get(target_id)
                    && visited.insert(child)
                {
                    queue.push_back(child);
                }
            }
            for dep in &row.dependencies {
                let (local_alias, target_spec) = dep
                    .split_once('=')
                    .map_or((None, dep.as_str()), |(lhs, rhs)| (Some(lhs), rhs));
                if let Some((dep_name, dep_ver)) = target_spec.rsplit_once('@') {
                    let local_key = local_alias.unwrap_or(dep_name);
                    if row.dependency_targets.contains_key(local_key) {
                        continue;
                    }
                    let resolved_name = row
                        .aliases
                        .iter()
                        .find_map(|[alias_local, alias_target]| {
                            (alias_local == local_key).then_some(alias_target.as_str())
                        })
                        .unwrap_or(dep_name);
                    if let Some(indices) = self
                        .by_name_ver
                        .get(&(resolved_name.to_string(), dep_ver.to_string()))
                    {
                        for &child in indices {
                            if visited.insert(child) {
                                queue.push_back(child);
                            }
                        }
                    }
                }
            }
            for peer in &row.peers {
                if row.peer_targets.contains_key(&peer.local_name) {
                    continue;
                }
                if let Some(indices) = self
                    .by_name_ver
                    .get(&(peer.target_name.clone(), peer.target_version.clone()))
                {
                    for &child in indices {
                        if visited.insert(child) {
                            queue.push_back(child);
                        }
                    }
                }
            }
        }

        let mut selected_rows: Vec<&FingerprintPackage> =
            visited.into_iter().map(|idx| &self.rows[idx]).collect();
        selected_rows.sort_unstable();

        let mut selected_local: Vec<&LocalProviderFingerprint> = self
            .local
            .iter()
            .filter(|local_pkg| {
                peer_names.contains(&local_pkg.name)
                    || selected_rows.iter().any(|row| {
                        row.name == local_pkg.name
                            && row.version == local_pkg.version
                            && row.source == local_pkg.source
                    })
            })
            .collect();
        selected_local.sort_unstable();

        let mut hasher = Sha256::new();
        hash_bytes(&mut hasher, b"lpm-workspace-root-peer-providers-v3");
        for peer_name in peer_names {
            hash_bytes(&mut hasher, peer_name.as_bytes());
        }
        for provider in &selected_direct {
            hash_bytes(&mut hasher, provider.name.as_bytes());
            hash_bytes(&mut hasher, provider.version.as_bytes());
            hash_bytes(&mut hasher, provider.source.as_bytes());
        }
        for package in &selected_rows {
            hash_fingerprint_package(&mut hasher, package);
        }
        for package in &selected_local {
            hash_bytes(&mut hasher, package.name.as_bytes());
            hash_bytes(&mut hasher, package.version.as_bytes());
            hash_bytes(&mut hasher, package.source.as_bytes());
            hash_bytes(&mut hasher, &package.manifest);
        }
        let peers_csv = peer_names.iter().cloned().collect::<Vec<_>>().join(",");
        let computed = Arc::<str>::from(format!(
            "v3:{peers_csv}:sha256-{}",
            hex::encode(hasher.finalize())
        ));
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer_names.clone(), Arc::clone(&computed));
        computed
    }

    pub(crate) fn fingerprint_matching(&self, locked: Option<&str>) -> Arc<str> {
        if let Some(locked) = locked {
            if let Some(peer_names) = parse_v3_peer_names(locked) {
                return self.fingerprint_for_peers_cached(&peer_names);
            }
            if locked == self.legacy_v2_default.as_ref() {
                return Arc::clone(&self.legacy_v2_default);
            }
            if let Some(active) = &self.legacy_v2_active
                && locked == active.as_ref()
            {
                return Arc::clone(active);
            }
        }
        Arc::clone(
            self.legacy_v2_active
                .as_ref()
                .unwrap_or(&self.legacy_v2_default),
        )
    }
}

fn parse_v3_peer_names(fingerprint: &str) -> Option<BTreeSet<String>> {
    let rest = fingerprint.strip_prefix("v3:")?;
    let (peers_csv, _digest) = rest.rsplit_once(":sha256-")?;
    if peers_csv.is_empty() {
        return None;
    }
    let names: BTreeSet<String> = peers_csv
        .split(',')
        .filter(|name| !name.is_empty())
        .map(ToString::to_string)
        .collect();
    (!names.is_empty()).then_some(names)
}

pub(super) fn root_provider_fingerprint_source_from_projection(
    root_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    omit_policy: InstallOmitPolicy,
) -> Option<RootProviderFingerprintSource> {
    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    root_provider_fingerprint_source_from_projection_parts(
        root_dir,
        lockfile,
        &packages,
        omit_policy,
    )
}

pub(super) fn root_provider_fingerprint_source_from_projection_parts(
    root_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&lpm_lockfile::LockedPackage],
    omit_policy: InstallOmitPolicy,
) -> Option<RootProviderFingerprintSource> {
    let manifest = root_manifest_bytes(root_dir);
    let package =
        crate::workspace_discovery_cache::read_workspace_root_package(root_dir).unwrap_or_default();
    let local_packages = root_workspace_install_packages(root_dir, &package)?;
    let direct =
        direct_provider_identities_from_packages(&package, lockfile, packages, &local_packages);
    let rows = packages
        .iter()
        .map(|lp| FingerprintPackage::from_locked(lp))
        .collect::<Vec<_>>();
    let local = local_provider_fingerprints(root_dir, &local_packages);
    Some(RootProviderFingerprintSource::new(
        &manifest,
        direct,
        rows,
        local,
        omit_policy,
    ))
}

#[cfg(test)]
pub(super) fn root_provider_fingerprint_from_projection(
    root_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    omit_policy: InstallOmitPolicy,
) -> Option<String> {
    root_provider_fingerprint_source_from_projection(root_dir, lockfile, omit_policy)
        .map(|source| source.fingerprint_matching(None).to_string())
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct ProviderIdentity {
    name: String,
    version: String,
    source: String,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct LocalProviderFingerprint {
    name: String,
    version: String,
    source: String,
    manifest: Vec<u8>,
}

/// Whether the peer `warning` names is bound to the member's own declaration
/// of it: that copy, even out of range, stays the only one rather than the
/// root's being imported beside it. An auto-installed peer is linked under its
/// name too, but no manifest declares it.
fn bound_to_own_declaration(
    packages: &[InstallPackage],
    consumer: &InstallPackage,
    warning: &PeerWarning,
    declared: &HashSet<&str>,
) -> bool {
    if !declared.contains(warning.peer.as_str()) {
        return false;
    }
    let linked_as_the_peer = |package: &InstallPackage| {
        package
            .root_link_names
            .as_ref()
            .is_some_and(|names| names.contains(&warning.peer))
    };
    match consumer.peer_targets.get(&warning.peer) {
        Some(target) => packages
            .iter()
            .any(|package| package.instance_id == Some(*target) && linked_as_the_peer(package)),
        None => warning.resolved_version.as_ref().is_some_and(|version| {
            packages.iter().any(|package| {
                package.is_direct
                    && package.name == warning.target
                    && package.version == *version
                    && linked_as_the_peer(package)
            })
        }),
    }
}

struct RootProviderSnapshot {
    root_dir: PathBuf,
    packages: Arc<[InstallPackage]>,
    direct_by_name: BTreeMap<String, Vec<usize>>,
    fingerprint_source: RootProviderFingerprintSource,
}

impl RootProviderSnapshot {
    fn new(
        root_dir: &Path,
        mut packages: Vec<InstallPackage>,
        workspace_packages: &[InstallPackage],
        omit_policy: InstallOmitPolicy,
        root_optional_dependency_names: &HashSet<String>,
        production_dependency_names: &HashSet<String>,
    ) -> Self {
        super::ensure_install_package_instance_ids(&mut packages);
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.set_packages(
            packages
                .iter()
                .map(super::lockfile::locked_package_from_install_package)
                .collect(),
        );
        let package = crate::workspace_discovery_cache::read_workspace_root_package(root_dir)
            .unwrap_or_default();
        let deps = super::manifest_install_deps(&package);
        lockfile.root_aliases = super::root_aliases_for_lockfile(&packages, &deps);
        lockfile.root_resolutions = super::root_resolutions_for_lockfile(&packages);
        let direct = direct_provider_identities(&package, &lockfile, workspace_packages);
        let rows = lockfile
            .packages
            .iter()
            .map(FingerprintPackage::from_locked)
            .collect::<Vec<_>>();
        let local = local_provider_fingerprints(root_dir, workspace_packages);
        let manifest = root_manifest_bytes(root_dir);
        let fingerprint_source =
            RootProviderFingerprintSource::new(&manifest, direct, rows, local, omit_policy);
        // The members the root links provide peers as the root's own
        // dependencies do; their rows are no part of what the root locks.
        let locked: HashSet<(&str, &str)> = packages
            .iter()
            .map(|package| (package.source.as_str(), package.name.as_str()))
            .collect();
        let mut workspace_packages: Vec<InstallPackage> = workspace_packages
            .iter()
            .filter(|member| !locked.contains(&(member.source.as_str(), member.name.as_str())))
            .cloned()
            .collect();
        drop(locked);
        super::ensure_install_package_instance_ids(&mut workspace_packages);
        packages.extend(workspace_packages);
        super::filter_omitted_packages(
            &mut packages,
            omit_policy,
            super::OmittedRoots {
                production: production_dependency_names,
                optional: root_optional_dependency_names,
            },
            &[],
        );
        let mut by_instance = HashMap::with_capacity(packages.len());
        let mut registry_by_name_version = HashMap::<(&str, &str), Vec<usize>>::new();
        let mut source_by_wrapper = HashMap::<String, Vec<usize>>::new();
        for (index, package) in packages.iter().enumerate() {
            if let Some(instance_id) = package.instance_id {
                by_instance.insert(instance_id, index);
            }
            if matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Registry { .. })
            ) {
                registry_by_name_version
                    .entry((package.name.as_str(), package.version.as_str()))
                    .or_default()
                    .push(index);
            }
            if let Some(wrapper_id) = package.wrapper_id_for_source() {
                source_by_wrapper.entry(wrapper_id).or_default().push(index);
            }
        }
        let mut exposed_indices = HashSet::new();
        let mut local_queue = VecDeque::new();
        let mut visited_locals = HashSet::new();
        for (index, package) in packages.iter().enumerate() {
            if package.is_direct {
                exposed_indices.insert(index);
                if matches!(
                    package.source_kind(),
                    Ok(lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
                ) && visited_locals.insert(index)
                {
                    local_queue.push_back(index);
                }
            }
        }
        while let Some(local_index) = local_queue.pop_front() {
            let local_pkg = &packages[local_index];
            for (local_name, version) in &local_pkg.dependencies {
                let child_index =
                    if let Some(target_id) = local_pkg.dependency_targets.get(local_name) {
                        by_instance.get(target_id).copied()
                    } else {
                        let target = local_pkg
                            .aliases
                            .get(local_name)
                            .map_or(local_name, |name| name);
                        source_by_wrapper
                            .get(version)
                            .or_else(|| {
                                registry_by_name_version.get(&(target.as_str(), version.as_str()))
                            })
                            .and_then(|candidates| match candidates.as_slice() {
                                [child] => Some(*child),
                                _ => None,
                            })
                    };
                if let Some(child_index) = child_index {
                    exposed_indices.insert(child_index);
                    if matches!(
                        packages[child_index].source_kind(),
                        Ok(lpm_lockfile::Source::Directory { .. }
                            | lpm_lockfile::Source::Link { .. })
                    ) && visited_locals.insert(child_index)
                    {
                        local_queue.push_back(child_index);
                    }
                }
            }
        }
        let mut direct_by_name = BTreeMap::<String, Vec<usize>>::new();
        for index in exposed_indices {
            direct_by_name
                .entry(packages[index].name.clone())
                .or_default()
                .push(index);
        }
        for candidates in direct_by_name.values_mut() {
            candidates.sort_unstable_by(|left, right| {
                packages[*right]
                    .is_direct
                    .cmp(&packages[*left].is_direct)
                    .then_with(|| packages[*right].version.cmp(&packages[*left].version))
                    .then_with(|| packages[*left].source.cmp(&packages[*right].source))
            });
        }
        Self {
            root_dir: root_dir.to_path_buf(),
            packages: Arc::from(packages),
            direct_by_name,
            fingerprint_source,
        }
    }

    fn reconcile(
        &self,
        project_dir: &Path,
        packages: &mut Vec<InstallPackage>,
        issues: MemberPeerIssues<'_>,
    ) -> BTreeSet<String> {
        let MemberPeerIssues {
            warnings,
            conflicts,
            declared,
        } = issues;
        let mut remaining = Vec::with_capacity(warnings.len());
        let mut used_peers = BTreeSet::new();
        for warning in warnings.drain(..) {
            if self.reconcile_warning(project_dir, packages, &warning, declared) {
                used_peers.insert(warning.target.clone());
                // The consumer now has a provider in range, so a conflict
                // naming it is settled too.
                for conflict in conflicts
                    .iter_mut()
                    .filter(|conflict| conflict.canonical == warning.target)
                {
                    conflict.unsatisfied_consumers.retain(|(consumer, range)| {
                        *consumer != warning.package || *range != warning.required_range
                    });
                }
                conflicts.retain(|conflict| !conflict.unsatisfied_consumers.is_empty());
            } else {
                remaining.push(warning);
            }
        }
        *warnings = remaining;
        used_peers
    }

    fn reconcile_warning(
        &self,
        project_dir: &Path,
        packages: &mut Vec<InstallPackage>,
        warning: &PeerWarning,
        declared: &HashSet<&str>,
    ) -> bool {
        super::ensure_install_package_instance_ids(packages);
        let Ok(range) = lpm_resolver::NpmRange::parse(&warning.required_range) else {
            return false;
        };
        let Some(provider_index) = self
            .direct_by_name
            .get(&warning.target)
            .into_iter()
            .flatten()
            .copied()
            .find(|index| {
                lpm_resolver::NpmVersion::parse(&self.packages[*index].version)
                    .ok()
                    .is_some_and(|version| range.satisfies(&version))
            })
        else {
            return false;
        };
        let mut consumer_indices = packages
            .iter()
            .enumerate()
            .filter(|(_, package)| {
                package.name == warning.package && package.version == warning.version
            })
            .map(|(index, _)| index);
        let Some(consumer_index) = consumer_indices.next() else {
            return false;
        };
        if consumer_indices.next().is_some() {
            return false;
        }
        if bound_to_own_declaration(packages, &packages[consumer_index], warning, declared) {
            return false;
        }

        let Some(closure) = self.provider_closure(provider_index) else {
            return false;
        };
        let mut imports = Vec::with_capacity(closure.len());
        let mut rebased_wrapper_ids = HashMap::with_capacity(closure.len());
        let mut rebased_instance_ids = HashMap::with_capacity(closure.len());
        for index in closure {
            let mut imported = self.packages[index].clone();
            let old_source = imported.source.clone();
            let old_wrapper_id = imported.wrapper_id_for_source();
            imported.source = rebase_local_source(&imported.source, &self.root_dir, project_dir);
            if imported.source != old_source {
                let Some(old_instance_id) = imported.instance_id else {
                    return false;
                };
                let new_instance_id = old_instance_id.rebase_source(
                    &imported.name,
                    &imported.version,
                    &imported.source,
                );
                imported.instance_id = Some(new_instance_id);
                rebased_instance_ids.insert(old_instance_id, new_instance_id);
            }
            if let (Some(old_wrapper_id), Some(new_wrapper_id)) =
                (old_wrapper_id, imported.wrapper_id_for_source())
            {
                rebased_wrapper_ids.insert(old_wrapper_id, new_wrapper_id);
            }
            if !package_can_be_imported(packages, &imported) {
                return false;
            }
            imports.push(imported);
        }

        for imported in &mut imports {
            for target in imported.dependency_targets.values_mut() {
                if let Some(rebased) = rebased_instance_ids.get(target) {
                    *target = *rebased;
                }
            }
            for target in imported.peer_targets.values_mut() {
                if let Some(rebased) = rebased_instance_ids.get(target) {
                    *target = *rebased;
                }
            }
            for (_, target) in &mut imported.dependencies {
                if let Some(rebased) = rebased_wrapper_ids.get(target) {
                    target.clone_from(rebased);
                }
            }
            for peer in &mut imported.peers {
                if let Some(wrapper_id) = peer.target_wrapper_id.as_mut()
                    && let Some(rebased) = rebased_wrapper_ids.get(wrapper_id)
                {
                    wrapper_id.clone_from(rebased);
                }
            }
        }
        if complete_imported_exact_targets(&mut imports).is_none() {
            return false;
        }

        let Some(imported_by_instance) = verified_imported_exact_target_index(&imports) else {
            return false;
        };

        let Some(mut provider_instance_id) = self.packages[provider_index].instance_id else {
            return false;
        };
        if let Some(rebased) = rebased_instance_ids.get(&provider_instance_id) {
            provider_instance_id = *rebased;
        }
        let Some(&provider_position) = imported_by_instance.get(&provider_instance_id) else {
            return false;
        };

        let provider = &imports[provider_position];
        let peer_binding = lpm_common::PeerEdge {
            local_name: warning.peer.clone(),
            target_name: warning.target.clone(),
            target_version: provider.version.clone(),
            target_wrapper_id: provider.wrapper_id_for_source(),
            // The root installs the provider, so the binding keeps it as a
            // required peer does: no member filter may drop what the root keeps.
            optional: false,
        };

        for mut imported in imports {
            if packages.iter().any(|package| {
                imported.instance_id.map_or_else(
                    || install_pkg_key(package) == install_pkg_key(&imported),
                    |instance_id| package.instance_id == Some(instance_id),
                )
            }) {
                continue;
            }
            imported.is_direct = false;
            imported.root_link_names = None;
            packages.push(imported);
        }
        let consumer = &mut packages[consumer_index];
        if let Some(edge) = consumer
            .peers
            .iter_mut()
            .find(|edge| edge.local_name == warning.peer)
        {
            edge.clone_from(&peer_binding);
        } else {
            consumer.peers.push(peer_binding);
            consumer
                .peers
                .sort_unstable_by(|left, right| left.local_name.cmp(&right.local_name));
        }
        consumer
            .peer_targets
            .insert(warning.peer.clone(), provider_instance_id);
        true
    }

    fn provider_closure(&self, provider_index: usize) -> Option<Vec<usize>> {
        let mut by_instance = HashMap::with_capacity(self.packages.len());
        let mut registry_by_name_version = HashMap::<(&str, &str), Vec<usize>>::new();
        let mut source_by_wrapper = HashMap::<String, Vec<usize>>::new();
        for (index, package) in self.packages.iter().enumerate() {
            if let Some(instance_id) = package.instance_id {
                by_instance.insert(instance_id, index);
            }
            if matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Registry { .. })
            ) {
                registry_by_name_version
                    .entry((&package.name, &package.version))
                    .or_default()
                    .push(index);
            }
            if let Some(wrapper_id) = package.wrapper_id_for_source() {
                source_by_wrapper.entry(wrapper_id).or_default().push(index);
            }
        }
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([provider_index]);
        while let Some(index) = queue.pop_front() {
            if !seen.insert(index) {
                continue;
            }
            let package = &self.packages[index];
            for (local_name, version) in &package.dependencies {
                if let Some(target_id) = package.dependency_targets.get(local_name) {
                    queue.push_back(*by_instance.get(target_id)?);
                    continue;
                }
                let target = package
                    .aliases
                    .get(local_name)
                    .map_or(local_name, |name| name);
                let candidates = source_by_wrapper.get(version).or_else(|| {
                    registry_by_name_version.get(&(target.as_str(), version.as_str()))
                })?;
                let [child] = candidates.as_slice() else {
                    return None;
                };
                queue.push_back(*child);
            }
            for peer in &package.peers {
                if let Some(target_id) = package.peer_targets.get(&peer.local_name) {
                    queue.push_back(*by_instance.get(target_id)?);
                    continue;
                }
                let candidates = match peer.target_wrapper_id.as_ref() {
                    Some(wrapper_id) => source_by_wrapper.get(wrapper_id),
                    None => registry_by_name_version
                        .get(&(peer.target_name.as_str(), peer.target_version.as_str())),
                }?;
                let [child] = candidates.as_slice() else {
                    return None;
                };
                queue.push_back(*child);
            }
        }
        let mut closure = seen.into_iter().collect::<Vec<_>>();
        closure.sort_unstable();
        Some(closure)
    }
}

#[cfg(test)]
thread_local! {
    static IMPORTED_EXACT_TARGET_OPERATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_imported_exact_target_operation() {
    IMPORTED_EXACT_TARGET_OPERATIONS.with(|operations| operations.set(operations.get() + 1));
}

fn verified_imported_exact_target_index(
    packages: &[InstallPackage],
) -> Option<HashMap<lpm_common::PackageInstanceId, usize>> {
    let mut by_instance = HashMap::with_capacity(packages.len());
    for (index, package) in packages.iter().enumerate() {
        #[cfg(test)]
        record_imported_exact_target_operation();
        if by_instance.insert(package.instance_id?, index).is_some() {
            return None;
        }
    }

    for imported in packages {
        if imported.dependency_targets.len() != imported.dependencies.len()
            || imported.peer_targets.len() != imported.peers.len()
        {
            return None;
        }
        for (local_name, target_value) in &imported.dependencies {
            let target_id = imported.dependency_targets.get(local_name)?;
            #[cfg(test)]
            record_imported_exact_target_operation();
            let target = &packages[*by_instance.get(target_id)?];
            let target_name = imported.aliases.get(local_name).unwrap_or(local_name);
            if target.name != *target_name
                || target_value != &target.version
                    && target.wrapper_id_for_source().as_deref() != Some(target_value.as_str())
            {
                return None;
            }
        }
        for peer in &imported.peers {
            let target_id = imported.peer_targets.get(&peer.local_name)?;
            #[cfg(test)]
            record_imported_exact_target_operation();
            let target = &packages[*by_instance.get(target_id)?];
            if target.name != peer.target_name
                || target.version != peer.target_version
                || target.wrapper_id_for_source() != peer.target_wrapper_id
            {
                return None;
            }
        }
    }
    Some(by_instance)
}

fn complete_imported_exact_targets(packages: &mut [InstallPackage]) -> Option<()> {
    let mut registry_by_coordinate = HashMap::<String, Vec<lpm_common::PackageInstanceId>>::new();
    let mut source_by_wrapper = HashMap::<String, Vec<lpm_common::PackageInstanceId>>::new();
    for package in packages.iter() {
        let instance_id = package.instance_id?;
        if matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Registry { .. })
        ) {
            registry_by_coordinate
                .entry(super::link_target_lookup_key(
                    &package.name,
                    &package.version,
                ))
                .or_default()
                .push(instance_id);
        }
        if let Some(wrapper_id) = package.wrapper_id_for_source() {
            source_by_wrapper
                .entry(wrapper_id)
                .or_default()
                .push(instance_id);
        }
    }
    for instances in registry_by_coordinate.values_mut() {
        instances.sort_unstable();
        instances.dedup();
    }
    for instances in source_by_wrapper.values_mut() {
        instances.sort_unstable();
        instances.dedup();
    }

    for package in packages {
        for (local_name, target_value) in &package.dependencies {
            if package.dependency_targets.contains_key(local_name) {
                continue;
            }
            let target_name = package.aliases.get(local_name).unwrap_or(local_name);
            let candidates = source_by_wrapper.get(target_value).or_else(|| {
                registry_by_coordinate
                    .get(&super::link_target_lookup_key(target_name, target_value))
            })?;
            let [instance_id] = candidates.as_slice() else {
                return None;
            };
            package
                .dependency_targets
                .insert(local_name.clone(), *instance_id);
        }
        for peer in &package.peers {
            if package.peer_targets.contains_key(&peer.local_name) {
                continue;
            }
            let candidates = peer
                .target_wrapper_id
                .as_ref()
                .and_then(|wrapper_id| source_by_wrapper.get(wrapper_id))
                .or_else(|| {
                    registry_by_coordinate.get(&super::link_target_lookup_key(
                        &peer.target_name,
                        &peer.target_version,
                    ))
                })?;
            let [instance_id] = candidates.as_slice() else {
                return None;
            };
            package
                .peer_targets
                .insert(peer.local_name.clone(), *instance_id);
        }
    }
    Some(())
}

/// The workspace members the root at `root_dir` declares, as bare packages
/// from their folders (see
/// [`super::source_resolution::workspace_member_root_packages`]); `None` when
/// its dependencies can't be read.
fn root_workspace_install_packages(
    root_dir: &Path,
    package: &lpm_workspace::PackageJson,
) -> Option<Vec<InstallPackage>> {
    let mut deps = super::manifest_install_deps(package);
    let optional_names = package.optional_dependencies.keys().cloned().collect();
    let context = super::prepare_workspace_install_context(
        root_dir,
        package,
        &mut deps,
        true,
        super::InstallOmitPolicy::default(),
        true,
    )
    .ok()?;
    let mut links = context.workspace_member_deps;
    links.extend(context.direct_workspace_member_deps);
    links.extend(context.own_workspace_peers.links);
    super::source_resolution::workspace_member_root_packages(root_dir, &links, &optional_names).ok()
}

/// [`root_workspace_install_packages`] of the workspace root at `root_dir`,
/// none when they can't be read.
fn root_member_packages(root_dir: &Path) -> Vec<InstallPackage> {
    let package =
        crate::workspace_discovery_cache::read_workspace_root_package(root_dir).unwrap_or_default();
    root_workspace_install_packages(root_dir, &package).unwrap_or_default()
}

fn direct_provider_identities(
    package: &lpm_workspace::PackageJson,
    lockfile: &lpm_lockfile::Lockfile,
    local_packages: &[InstallPackage],
) -> Vec<ProviderIdentity> {
    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    direct_provider_identities_from_packages(package, lockfile, &packages, local_packages)
}

fn direct_provider_identities_from_packages(
    package: &lpm_workspace::PackageJson,
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&lpm_lockfile::LockedPackage],
    local_packages: &[InstallPackage],
) -> Vec<ProviderIdentity> {
    let deps = super::manifest_install_deps(package);
    let mut direct = Vec::with_capacity(deps.len());
    let rows = super::lockfile::LockedRows::indexed(packages);
    for (local_name, requested_spec) in &deps {
        let target = lockfile
            .root_aliases
            .get(local_name)
            .map_or(local_name.as_str(), String::as_str);
        if let Some(package) = super::lockfile::select_locked_root_package_from_rows(
            lockfile,
            &rows,
            local_name,
            target,
            requested_spec,
        ) {
            direct.push(ProviderIdentity {
                name: package.name.clone(),
                version: package.version.clone(),
                source: package
                    .source
                    .clone()
                    .unwrap_or_else(default_registry_source),
            });
            continue;
        }
        if let Some(package) = local_packages.iter().find(|package| {
            package
                .root_link_names
                .as_ref()
                .is_some_and(|names| names.iter().any(|name| name == local_name))
        }) {
            direct.push(ProviderIdentity {
                name: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
            });
        }
    }
    direct
}

fn local_provider_fingerprints(
    root_dir: &Path,
    packages: &[InstallPackage],
) -> Vec<LocalProviderFingerprint> {
    packages
        .iter()
        .filter_map(|package| {
            let path = match package.source_kind().ok()? {
                lpm_lockfile::Source::Directory { path } | lpm_lockfile::Source::Link { path } => {
                    path
                }
                _ => return None,
            };
            let manifest = lpm_common::read_file_capped(
                &root_dir.join(path).join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .unwrap_or_default();
            Some(LocalProviderFingerprint {
                name: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
                manifest,
            })
        })
        .collect()
}

fn rebase_local_source(source: &str, source_base: &Path, target_base: &Path) -> String {
    let Ok(source_kind) = lpm_lockfile::Source::parse(source) else {
        return source.to_string();
    };
    let (kind, path) = match source_kind {
        lpm_lockfile::Source::Directory { path } => ("directory", path),
        lpm_lockfile::Source::Link { path } => ("link", path),
        _ => return source.to_string(),
    };
    let absolute = source_base.join(path);
    let relative = pathdiff::diff_paths(&absolute, target_base).unwrap_or(absolute);
    let mut path = relative.to_string_lossy().replace('\\', "/");
    if path.is_empty() {
        path.push('.');
    }
    format!("{kind}+{path}")
}

fn package_can_be_imported(packages: &[InstallPackage], root_package: &InstallPackage) -> bool {
    for package in packages.iter().filter(|package| {
        package.name == root_package.name && package.version == root_package.version
    }) {
        if package.source != root_package.source {
            return false;
        }
        if install_pkg_key(package) == install_pkg_key(root_package)
            && !package_graph_matches(package, root_package)
        {
            return false;
        }
    }
    true
}

fn package_graph_matches(left: &InstallPackage, right: &InstallPackage) -> bool {
    let mut left_dependencies = left.dependencies.clone();
    let mut right_dependencies = right.dependencies.clone();
    left_dependencies.sort_unstable();
    right_dependencies.sort_unstable();
    let mut left_peers: Vec<&lpm_common::PeerEdge> = left.peers.iter().collect();
    let mut right_peers: Vec<&lpm_common::PeerEdge> = right.peers.iter().collect();
    left_peers.sort_unstable();
    right_peers.sort_unstable();
    left_dependencies == right_dependencies
        && left.aliases == right.aliases
        && left_peers.len() == right_peers.len()
        && left_peers
            .iter()
            .zip(&right_peers)
            .all(|(left, right)| left.links_same_provider(right))
        && left.integrity == right.integrity
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct FingerprintPackage {
    name: String,
    version: String,
    source: String,
    integrity: String,
    dependencies: Vec<String>,
    aliases: Vec<[String; 2]>,
    peers: Vec<lpm_common::PeerEdge>,
    platform: Vec<String>,
    node_engine: String,
    optional: bool,
    instance_id: Option<lpm_common::PackageInstanceId>,
    dependency_targets: BTreeMap<String, lpm_common::PackageInstanceId>,
    peer_targets: BTreeMap<String, lpm_common::PackageInstanceId>,
}

impl FingerprintPackage {
    fn from_locked(package: &lpm_lockfile::LockedPackage) -> Self {
        let mut dependencies = package.dependencies.clone();
        dependencies.sort_unstable();
        let mut aliases = package.alias_dependencies.clone();
        aliases.sort_unstable();
        let mut peers = if package.peer_edges.is_empty() {
            package
                .peers
                .iter()
                .filter_map(|value| {
                    value.rfind('@').map(|at| {
                        lpm_common::PeerEdge::registry(&value[..at], &value[..at], &value[at + 1..])
                    })
                })
                .collect()
        } else {
            package.peer_edges.clone()
        };
        peers.sort_unstable();
        let mut platform: Vec<String> = package
            .os
            .iter()
            .map(|value| format!("os:{value}"))
            .chain(package.cpu.iter().map(|value| format!("cpu:{value}")))
            .chain(package.libc.iter().map(|value| format!("libc:{value}")))
            .collect();
        platform.sort_unstable();
        Self {
            name: package.name.clone(),
            version: package.version.clone(),
            source: package
                .source
                .clone()
                .unwrap_or_else(default_registry_source),
            integrity: package.integrity.clone().unwrap_or_default(),
            dependencies,
            aliases,
            peers,
            platform,
            node_engine: package.node_engine.clone().unwrap_or_default(),
            optional: package.optional,
            instance_id: package.instance_id,
            dependency_targets: package.dependency_targets.clone(),
            peer_targets: package.peer_targets.clone(),
        }
    }
}

fn hash_fingerprint_package(hasher: &mut Sha256, package: &FingerprintPackage) {
    hash_bytes(hasher, package.name.as_bytes());
    hash_bytes(hasher, package.version.as_bytes());
    hash_bytes(hasher, package.source.as_bytes());
    hash_bytes(hasher, package.integrity.as_bytes());
    for dependency in &package.dependencies {
        hash_bytes(hasher, dependency.as_bytes());
    }
    for alias in &package.aliases {
        hash_bytes(hasher, alias[0].as_bytes());
        hash_bytes(hasher, alias[1].as_bytes());
    }
    for peer in &package.peers {
        hash_bytes(hasher, peer.local_name.as_bytes());
        hash_bytes(hasher, peer.target_name.as_bytes());
        hash_bytes(hasher, peer.target_version.as_bytes());
        hash_bytes(
            hasher,
            peer.target_wrapper_id.as_deref().unwrap_or("").as_bytes(),
        );
    }
    for platform in &package.platform {
        hash_bytes(hasher, platform.as_bytes());
    }
    hash_bytes(hasher, package.node_engine.as_bytes());
    hash_bytes(hasher, &[u8::from(package.optional)]);
}

fn root_provider_fingerprint(
    manifest: &[u8],
    direct: &[ProviderIdentity],
    packages: &[FingerprintPackage],
    local: &[LocalProviderFingerprint],
    omit_policy: InstallOmitPolicy,
) -> String {
    let mut hasher = Sha256::new();
    hash_bytes(&mut hasher, b"lpm-workspace-root-peer-providers-v2");
    hash_bytes(
        &mut hasher,
        &[u8::from(omit_policy.dev), u8::from(omit_policy.optional)],
    );
    hash_bytes(&mut hasher, manifest);
    let mut direct = direct.to_vec();
    direct.sort_unstable();
    direct.dedup();
    for provider in direct {
        hash_bytes(&mut hasher, provider.name.as_bytes());
        hash_bytes(&mut hasher, provider.version.as_bytes());
        hash_bytes(&mut hasher, provider.source.as_bytes());
    }
    let mut packages = packages.iter().collect::<Vec<_>>();
    packages.sort_unstable();
    for package in packages {
        hash_fingerprint_package(&mut hasher, package);
    }
    let mut local = local.iter().collect::<Vec<_>>();
    local.sort_unstable();
    for package in local {
        hash_bytes(&mut hasher, package.name.as_bytes());
        hash_bytes(&mut hasher, package.version.as_bytes());
        hash_bytes(&mut hasher, package.source.as_bytes());
        hash_bytes(&mut hasher, &package.manifest);
    }
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn hash_bytes(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn root_manifest_bytes(root_dir: &Path) -> Vec<u8> {
    lpm_common::read_file_capped(
        &root_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default()
}

fn default_registry_source() -> String {
    "registry+https://registry.npmjs.org".to_string()
}

pub(super) async fn wait_for_materialization() -> u128 {
    if let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) {
        task.wait_for_materialization().await
    } else {
        0
    }
}

pub(super) async fn acquire_isolated_resolution_permit() -> Option<OwnedSemaphorePermit> {
    let coordinator = ACTIVE_TASK
        .try_with(|task| Arc::clone(&task.coordinator))
        .ok()?;
    Some(
        Arc::clone(&coordinator.isolated_resolution_permits)
            .acquire_owned()
            .await
            .expect("isolated resolution semaphore must outlive target tasks"),
    )
}

pub(super) async fn acquire_post_union_materialization_permit() -> Option<OwnedSemaphorePermit> {
    let coordinator = ACTIVE_TASK
        .try_with(|task| Arc::clone(&task.coordinator))
        .ok()?;
    Some(
        Arc::clone(&coordinator.post_union_materialization_permits)
            .acquire_owned()
            .await
            .expect("post-union materialization semaphore must outlive target tasks"),
    )
}

pub(super) fn enter_commit() -> u128 {
    if let Ok(task) = ACTIVE_TASK.try_with(Arc::clone) {
        task.enter_commit()
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct TraceBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for TraceBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for TraceBuffer {
        type Writer = TraceBuffer;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    fn workspace_union_request_with_route_table(
        route_table: lpm_registry::RouteTable,
    ) -> WorkspaceUnionRequest {
        WorkspaceUnionRequest {
            project_dir: PathBuf::from("."),
            omit_policy_is_default: true,
            has_patches: false,
            dependency_engine_policy: Arc::new(
                crate::engine_check::prepare_dependency_policy_in_context(
                    Path::new("."),
                    Path::new("."),
                    true,
                    true,
                    crate::engine_check::NodeVersionReuse::recorded(None),
                )
                .unwrap(),
            ),
            client: Arc::new(lpm_registry::RegistryClient::new().with_cache_dir(None)),
            root_dependencies: lpm_resolver::RootDependencies::required(HashMap::new()),
            overrides: lpm_resolver::OverrideSet::empty(),
            route_table,
            npm_fanout: 8,
            shared_cache: Some(Arc::new(dashmap::DashMap::new())),
            workspace_members: None,
            local_override_targets: Vec::new(),
            auto_install_peers: true,
            include_optional_dependencies: true,
            policy: lpm_resolver::ResolverPolicy::default(),
            selected_package_tx: None,
            target_platform: lpm_common::platform::TargetPlatform::effective(),
        }
    }

    fn workspace_union_request() -> WorkspaceUnionRequest {
        workspace_union_request_with_route_table(lpm_registry::RouteTable::from_mode_only(
            lpm_registry::RouteMode::Direct,
        ))
    }

    fn install_package(name: &str, source: &str, is_direct: bool) -> InstallPackage {
        InstallPackage {
            instance_id: None,
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: source.to_string(),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            root_link_names: is_direct.then(|| vec![name.to_string()]),
            is_direct,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        }
    }

    fn credentialed_route_table(token: &str) -> lpm_registry::RouteTable {
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!(
                "registry=https://registry.internal/\n//registry.internal/:_authToken={token}\n"
            ),
            "test",
            &|_| None,
        );
        lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc)
            .expect("valid route table")
    }

    fn default_route_table_with_npm_auth() -> lpm_registry::RouteTable {
        let npmrc = lpm_registry::NpmrcConfig::parse(
            "//registry.npmjs.org/:_authToken=npm-token\n",
            "test",
            &|_| None,
        );
        lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc)
            .expect("valid route table")
    }

    fn tls_customized_route_table() -> lpm_registry::RouteTable {
        let npmrc = lpm_registry::NpmrcConfig::parse("strict-ssl=false\n", "test", &|_| None);
        lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc)
            .expect("valid route table")
    }

    fn unshareable_tls_route_table() -> lpm_registry::RouteTable {
        let npmrc = lpm_registry::NpmrcConfig::parse(
            "//registry.internal/:cafile=relative/missing-ca.pem\n",
            "test",
            &|_| None,
        );
        lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc)
            .expect("valid route table")
    }

    async fn workspace_union_results_for_routes(
        first_route: lpm_registry::RouteTable,
        second_route: lpm_registry::RouteTable,
    ) -> (
        Option<lpm_resolver::ResolveResult>,
        Option<lpm_resolver::ResolveResult>,
    ) {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_union_at_unix(
            2,
            None,
            current_unix_timestamp(),
        ));
        let (first, second) =
            workspace_union_resolutions(&coordinator, first_route, second_route).await;
        let projected = |resolution| match resolution {
            WorkspaceUnionResolution::Projected(projection) => Some(*projection.result),
            WorkspaceUnionResolution::Isolated { .. } => None,
        };
        (projected(first), projected(second))
    }

    async fn workspace_union_resolutions(
        coordinator: &Arc<WorkspaceResolutionCoordinator>,
        first_route: lpm_registry::RouteTable,
        second_route: lpm_registry::RouteTable,
    ) -> (WorkspaceUnionResolution, WorkspaceUnionResolution) {
        let local = tokio::task::LocalSet::new();
        let (first, second) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async {
                                resolve_workspace_union(workspace_union_request_with_route_table(
                                    first_route,
                                ))
                                .await
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                resolve_workspace_union(workspace_union_request_with_route_table(
                                    second_route,
                                ))
                                .await
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        (first.unwrap().unwrap(), second.unwrap().unwrap())
    }

    async fn fact_caches_for_resolution_importers(
        route_table: lpm_registry::RouteTable,
    ) -> (
        Option<lpm_resolver::SharedCache>,
        Option<lpm_resolver::SharedCache>,
    ) {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        let local = tokio::task::LocalSet::new();
        let (first, second) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        let route_table = route_table.clone();
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async {
                                Ok::<_, ()>(resolver_fact_cache_for_importer(&route_table))
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                Ok::<_, ()>(resolver_fact_cache_for_importer(&route_table))
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        (first.unwrap().unwrap(), second.unwrap().unwrap())
    }

    async fn metadata_concurrency_for_resolution_importers(
        route_table: lpm_registry::RouteTable,
        requested_fanout: usize,
    ) -> (
        Option<lpm_resolver::SharedMetadataConcurrency>,
        Option<lpm_resolver::SharedMetadataConcurrency>,
    ) {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        let local = tokio::task::LocalSet::new();
        let (first, second) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        let route_table = route_table.clone();
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async {
                                Ok::<_, ()>(resolver_metadata_concurrency_for_importer(
                                    &route_table,
                                    requested_fanout,
                                ))
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                Ok::<_, ()>(resolver_metadata_concurrency_for_importer(
                                    &route_table,
                                    requested_fanout,
                                ))
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        (first.unwrap().unwrap(), second.unwrap().unwrap())
    }

    #[test]
    fn the_root_provider_fingerprint_doesnt_depend_on_whether_a_peer_edge_is_optional() {
        let fingerprint = |optional: bool| {
            root_provider_fingerprint(
                br#"{"name":"root"}"#,
                &[],
                &[FingerprintPackage {
                    name: "plugin".to_string(),
                    version: "1.0.0".to_string(),
                    source: default_registry_source(),
                    integrity: String::new(),
                    dependencies: Vec::new(),
                    aliases: Vec::new(),
                    peers: vec![
                        lpm_common::PeerEdge::registry("react", "react", "18.2.0")
                            .optional(optional),
                    ],
                    platform: Vec::new(),
                    node_engine: String::new(),
                    optional: false,
                    instance_id: None,
                    dependency_targets: BTreeMap::new(),
                    peer_targets: BTreeMap::new(),
                }],
                &[],
                InstallOmitPolicy::default(),
            )
        };

        assert_eq!(
            fingerprint(false),
            "sha256-7c7ead7a3dede6abd10e2548e18538fd7743e386fbcbacb4ed1f8cf305340221",
            "a member's recorded fingerprint stays valid for required edges"
        );
        assert_eq!(
            fingerprint(true),
            fingerprint(false),
            "the flag follows from the consumer's manifest, and a lockfile below version 15 drops it, \
             so a member's recorded fingerprint must not change with it"
        );
    }

    #[test]
    fn a_root_package_matches_a_members_copy_whose_peer_edges_differ_only_in_optionality() {
        let source = "registry+https://registry.npmjs.org";
        let mut root = install_package("plugin", source, false);
        root.peers =
            vec![lpm_common::PeerEdge::registry("react", "react", "18.2.0").optional(true)];
        let mut member = root.clone();
        member.peers[0].optional = false;

        assert!(
            package_graph_matches(&root, &member),
            "both copies link the same provider"
        );
    }

    #[test]
    fn root_provider_reconciliation_binds_an_optional_peer_through_a_required_edge() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();
        let source = "registry+https://registry.npmjs.org";
        let mut provider = install_package("react", source, true);
        provider.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "react",
            "1.0.0",
            source,
            "root/react",
        ));
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let mut consumer = install_package("plugin", source, false);
        consumer.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "plugin",
            "1.0.0",
            source,
            "root/plugin",
        ));
        let mut packages = vec![consumer];
        let mut warnings = vec![PeerWarning {
            package: "plugin".to_string(),
            version: "1.0.0".to_string(),
            peer: "react".to_string(),
            target: "react".to_string(),
            required_range: "^1.0.0".to_string(),
            resolved_version: Some("0.9.0".to_string()),
            optional: true,
        }];

        assert!(
            !snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );

        let consumer = packages
            .iter()
            .find(|package| package.name == "plugin")
            .unwrap();
        assert_eq!(consumer.peers.len(), 1, "{:?}", consumer.peers);
        assert!(
            !consumer.peers[0].optional,
            "the root keeps the provider, so an omit or platform filter mustn't drop it"
        );
    }

    #[test]
    fn missing_root_projection_has_no_peer_provider_fingerprint() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"root","private":true,"dependencies":{"peer":"1.0.0"}}"#,
        )
        .unwrap();

        let coordinator = super::super::workspace_lockfile::WorkspaceLockfileCoordinator::new(
            directory.path(),
            &[],
        )
        .unwrap();
        let fingerprint = coordinator.projection(".").ok().and_then(|lockfile| {
            root_provider_fingerprint_from_projection(
                directory.path(),
                &lockfile,
                InstallOmitPolicy::default(),
            )
        });

        assert_eq!(fingerprint, None);
    }

    #[test]
    fn root_provider_reconciliation_binds_aliased_peer_to_exact_local_source() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        std::fs::create_dir_all(workspace.path().join("provider")).unwrap();
        std::fs::write(
            workspace.path().join("provider/package.json"),
            br#"{"name":"react","version":"1.0.0"}"#,
        )
        .unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();

        let mut provider = install_package("react", "directory+provider", true);
        let provider_id = lpm_common::PackageInstanceId::derive(
            "react",
            "1.0.0",
            "directory+provider",
            "root/react",
        );
        provider.instance_id = Some(provider_id);
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let mut consumer = install_package(
            "compat-consumer",
            "registry+https://registry.npmjs.org",
            false,
        );
        consumer.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "compat-consumer",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/compat-consumer",
        ));
        let mut packages = vec![consumer];
        let mut warnings = vec![PeerWarning {
            package: "compat-consumer".to_string(),
            version: "1.0.0".to_string(),
            peer: "react-compat".to_string(),
            target: "react".to_string(),
            required_range: "*".to_string(),
            resolved_version: None,
            optional: false,
        }];

        assert!(
            !snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );
        assert!(warnings.is_empty());
        let imported_provider = packages
            .iter()
            .find(|package| package.name == "react")
            .expect("root provider imported");
        assert_eq!(
            imported_provider.instance_id,
            Some(provider_id.rebase_source("react", "1.0.0", &imported_provider.source,)),
            "rebased local sources must receive identities derived from their projected source",
        );
        let consumer = packages
            .iter()
            .find(|package| package.name == "compat-consumer")
            .unwrap();
        assert_eq!(
            consumer.peers,
            [lpm_common::PeerEdge {
                local_name: "react-compat".to_string(),
                target_name: "react".to_string(),
                target_version: "1.0.0".to_string(),
                target_wrapper_id: imported_provider.wrapper_id_for_source(),
                optional: false,
            }]
        );
        assert_eq!(
            consumer.peer_targets.get("react-compat"),
            imported_provider.instance_id.as_ref()
        );
    }

    #[test]
    fn root_provider_closure_imports_exact_local_dependency_without_same_coordinate_registry_row() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();

        let mut provider = install_package("provider", "directory+provider", true);
        let provider_id = lpm_common::PackageInstanceId::derive(
            "provider",
            "1.0.0",
            "directory+provider",
            "root/provider",
        );
        provider.instance_id = Some(provider_id);
        let mut local_child = install_package("child", "directory+local-child", false);
        let local_child_id = lpm_common::PackageInstanceId::derive(
            "child",
            "1.0.0",
            "directory+local-child",
            "root/provider/child",
        );
        local_child.instance_id = Some(local_child_id);
        let local_wrapper = local_child.wrapper_id_for_source().unwrap();
        provider
            .dependencies
            .push(("child".to_string(), local_wrapper.clone()));
        provider
            .dependency_targets
            .insert("child".to_string(), local_child_id);
        let registry_child = install_package("child", "registry+https://registry.npmjs.org", false);
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider, registry_child, local_child],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let mut packages = vec![install_package(
            "consumer",
            "registry+https://registry.npmjs.org",
            false,
        )];
        let mut warnings = vec![PeerWarning {
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            peer: "provider".to_string(),
            target: "provider".to_string(),
            required_range: "*".to_string(),
            resolved_version: None,
            optional: false,
        }];

        assert!(
            !snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );

        let children = packages
            .iter()
            .filter(|package| package.name == "child")
            .collect::<Vec<_>>();
        assert_eq!(children.len(), 1);
        let imported_wrapper = children[0].wrapper_id_for_source().unwrap();
        let imported_provider = packages
            .iter()
            .find(|package| package.name == "provider")
            .expect("provider imported");
        assert_ne!(imported_wrapper, local_wrapper);
        assert_eq!(imported_provider.dependencies[0].1, imported_wrapper);
        let imported_child_id = children[0].instance_id.unwrap();
        assert_eq!(
            imported_provider.instance_id,
            Some(provider_id.rebase_source("provider", "1.0.0", &imported_provider.source,))
        );
        assert_eq!(
            imported_child_id,
            local_child_id.rebase_source("child", "1.0.0", &children[0].source)
        );
        assert_eq!(
            imported_provider.dependency_targets.get("child"),
            Some(&imported_child_id),
            "exact dependency targets must follow the rebased local instance",
        );
    }

    #[test]
    fn reconciled_manifest_workspace_peer_is_not_persisted_as_ambient() {
        let provider_id = lpm_common::PackageInstanceId::derive(
            "workspace-lib",
            "1.0.0",
            "directory+../workspace-lib",
            "root/workspace-lib",
        );
        let consumer_id = lpm_common::PackageInstanceId::derive(
            "consumer",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/consumer",
        );
        let mut provider = install_package("workspace-lib", "directory+../workspace-lib", true);
        provider.instance_id = Some(provider_id);
        provider.root_link_names = Some(vec!["workspace-lib".to_string()]);
        let mut consumer = install_package("consumer", "registry+https://registry.npmjs.org", true);
        consumer.instance_id = Some(consumer_id);
        consumer.peers = vec![lpm_common::PeerEdge {
            local_name: "workspace-lib".to_string(),
            target_name: "workspace-lib".to_string(),
            target_version: "1.0.0".to_string(),
            target_wrapper_id: provider.wrapper_id_for_source(),
            optional: false,
        }];
        consumer
            .peer_targets
            .insert("workspace-lib".to_string(), provider_id);
        let mut packages = vec![consumer, provider];
        let mut ambient = vec!["workspace-lib".to_string()];

        reconcile_ambient_peer_roots(
            &mut packages,
            &mut ambient,
            &HashSet::from(["workspace-lib"]),
            &HashSet::new(),
            &HashSet::new(),
        )
        .expect("reconcile declared workspace provider");

        assert!(ambient.is_empty());
    }

    #[test]
    fn manifest_alias_does_not_suppress_canonical_ambient_peer_root() {
        let provider_id = lpm_common::PackageInstanceId::derive(
            "react",
            "17.0.0",
            "registry+https://registry.npmjs.org",
            "root/react-17",
        );
        let consumer_id = lpm_common::PackageInstanceId::derive(
            "consumer",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/consumer",
        );
        let mut provider = install_package("react", "registry+https://registry.npmjs.org", true);
        provider.version = "17.0.0".to_string();
        provider.instance_id = Some(provider_id);
        provider.root_link_names = Some(vec!["react-17".to_string()]);
        let mut consumer = install_package("consumer", "registry+https://registry.npmjs.org", true);
        consumer.instance_id = Some(consumer_id);
        consumer.peers = vec![lpm_common::PeerEdge {
            local_name: "react".to_string(),
            target_name: "react".to_string(),
            target_version: "17.0.0".to_string(),
            target_wrapper_id: provider.wrapper_id_for_source(),
            optional: false,
        }];
        consumer
            .peer_targets
            .insert("react".to_string(), provider_id);
        let mut packages = vec![consumer, provider];
        let mut ambient = Vec::new();

        reconcile_ambient_peer_roots(
            &mut packages,
            &mut ambient,
            &HashSet::from(["react-17"]),
            &HashSet::new(),
            &HashSet::new(),
        )
        .expect("reconcile canonical peer beside manifest alias");

        let provider = packages
            .iter()
            .find(|package| package.name == "react")
            .expect("provider remains present");
        assert_eq!(
            (ambient.as_slice(), provider.root_link_names.as_deref()),
            (
                &["react".to_string()][..],
                Some(&["react".to_string(), "react-17".to_string()][..]),
            ),
        );
    }

    #[test]
    fn an_automatic_peer_keeps_its_root_under_a_declared_name_no_direct_package_holds() {
        let source = "registry+https://registry.npmjs.org";
        let instance = |name: &str, version: &str, path: &str| {
            lpm_common::PackageInstanceId::derive(name, version, source, path)
        };
        let peer_on = |target: &InstallPackage| lpm_common::PeerEdge {
            local_name: "foo".to_string(),
            target_name: "foo".to_string(),
            target_version: target.version.clone(),
            target_wrapper_id: target.wrapper_id_for_source(),
            optional: false,
        };
        let mut foo_two = install_package("foo", source, false);
        foo_two.version = "2.0.0".to_string();
        foo_two.instance_id = Some(instance("foo", "2.0.0", "root/foo"));
        foo_two.root_link_names = Some(vec!["foo".to_string()]);
        let mut foo_one = install_package("foo", source, false);
        foo_one.instance_id = Some(instance("foo", "1.0.0", "root/wrapper/foo"));
        let mut consumer = install_package("zz-p2", source, true);
        consumer.instance_id = Some(instance("zz-p2", "1.0.0", "root/zz-p2"));
        consumer.peers = vec![peer_on(&foo_two)];
        consumer
            .peer_targets
            .insert("foo".to_string(), foo_two.instance_id.unwrap());
        let mut nested = install_package("nested", source, false);
        nested.instance_id = Some(instance("nested", "1.0.0", "root/wrapper/nested"));
        nested.peers = vec![peer_on(&foo_one)];
        nested
            .peer_targets
            .insert("foo".to_string(), foo_one.instance_id.unwrap());
        let mut packages = vec![consumer, nested, foo_two, foo_one];
        let mut ambient = vec!["foo".to_string()];

        reconcile_ambient_peer_roots(
            &mut packages,
            &mut ambient,
            &HashSet::from(["foo", "zz-p2"]),
            &HashSet::new(),
            &HashSet::new(),
        )
        .expect("an unresolved optional declaration leaves the automatic peer its root");

        let roots = packages
            .iter()
            .filter(|package| package.name == "foo")
            .map(|package| (package.version.as_str(), package.root_link_names.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            roots,
            vec![("2.0.0", Some(vec!["foo".to_string()])), ("1.0.0", None)]
        );
    }

    #[test]
    fn imported_exact_target_validation_scales_linearly_with_package_count() {
        const PACKAGE_COUNT: usize = 64;
        let source = "registry+https://registry.npmjs.org";
        let mut packages = (0..PACKAGE_COUNT)
            .map(|index| {
                let name = format!("node-{index}");
                let mut package = install_package(&name, source, false);
                package.instance_id = Some(lpm_common::PackageInstanceId::derive(
                    &name,
                    "1.0.0",
                    source,
                    &format!("root/{name}"),
                ));
                package
            })
            .collect::<Vec<_>>();
        for index in 0..PACKAGE_COUNT - 1 {
            let target_name = packages[index + 1].name.clone();
            let target_id = packages[index + 1].instance_id.unwrap();
            packages[index]
                .dependencies
                .push(("next".to_string(), "1.0.0".to_string()));
            packages[index]
                .aliases
                .insert("next".to_string(), target_name);
            packages[index]
                .dependency_targets
                .insert("next".to_string(), target_id);
        }

        IMPORTED_EXACT_TARGET_OPERATIONS.with(|operations| operations.set(0));
        let index = verified_imported_exact_target_index(&packages)
            .expect("the exact imported graph must validate");
        let operations = IMPORTED_EXACT_TARGET_OPERATIONS.with(std::cell::Cell::get);

        assert_eq!(index.len(), PACKAGE_COUNT);
        assert!(
            operations <= PACKAGE_COUNT * 2,
            "exact-target validation performed {operations} indexed operations for {PACKAGE_COUNT} packages"
        );
    }

    #[test]
    fn imported_exact_target_validation_rejects_duplicate_instance_ids() {
        let source = "registry+https://registry.npmjs.org";
        let mut first = install_package("first", source, false);
        let mut second = install_package("second", source, false);
        let duplicate =
            lpm_common::PackageInstanceId::derive("first", "1.0.0", source, "root/first");
        first.instance_id = Some(duplicate);
        second.instance_id = Some(duplicate);

        assert!(verified_imported_exact_target_index(&[first, second]).is_none());
    }

    #[test]
    fn imported_exact_target_validation_rejects_missing_instance_ids() {
        let package = install_package(
            "missing-instance",
            "registry+https://registry.npmjs.org",
            false,
        );

        assert!(verified_imported_exact_target_index(&[package]).is_none());
    }

    #[test]
    fn imported_exact_target_validation_rejects_incomplete_dependency_targets() {
        let source = "registry+https://registry.npmjs.org";
        let mut parent = install_package("parent", source, false);
        let mut child = install_package("child", source, false);
        parent.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "parent",
            "1.0.0",
            source,
            "root/parent",
        ));
        child.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "child",
            "1.0.0",
            source,
            "root/parent/child",
        ));
        parent
            .dependencies
            .push(("child".to_string(), "1.0.0".to_string()));

        assert!(verified_imported_exact_target_index(&[parent, child]).is_none());
    }

    #[test]
    fn root_provider_closure_follows_exact_contextual_dependency_target() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();
        let source = "registry+https://registry.npmjs.org";

        let mut provider = install_package("provider", source, true);
        let provider_id =
            lpm_common::PackageInstanceId::derive("provider", "1.0.0", source, "root/provider");
        let unused_child_id =
            lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "root/unused/child");
        let selected_child_id =
            lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "root/provider/child");
        provider.instance_id = Some(provider_id);
        provider
            .dependencies
            .push(("child".to_string(), "1.0.0".to_string()));
        provider
            .dependency_targets
            .insert("child".to_string(), selected_child_id);
        let mut unused_child = install_package("child", source, false);
        unused_child.instance_id = Some(unused_child_id);
        let mut selected_child = unused_child.clone();
        selected_child.instance_id = Some(selected_child_id);
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider, unused_child, selected_child],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let mut consumer = install_package("consumer", source, false);
        consumer.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "consumer",
            "1.0.0",
            source,
            "root/consumer",
        ));
        let mut packages = vec![consumer];
        let mut warnings = vec![PeerWarning {
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            peer: "provider".to_string(),
            target: "provider".to_string(),
            required_range: "*".to_string(),
            resolved_version: None,
            optional: false,
        }];

        assert!(
            !snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );

        let imported_children = packages
            .iter()
            .filter(|package| package.name == "child")
            .map(|package| package.instance_id.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(imported_children, vec![selected_child_id]);
    }

    #[test]
    fn root_provider_closure_imports_only_exact_peer_wrapper() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();

        let mut provider = install_package("provider", "directory+provider", true);
        let local_peer = install_package("runtime", "directory+runtime", false);
        let local_wrapper = local_peer.wrapper_id_for_source().unwrap();
        provider.peers = vec![lpm_common::PeerEdge {
            local_name: "runtime".to_string(),
            target_name: "runtime".to_string(),
            target_version: "1.0.0".to_string(),
            target_wrapper_id: Some(local_wrapper.clone()),
            optional: false,
        }];
        let registry_peer =
            install_package("runtime", "registry+https://registry.npmjs.org", false);
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider, registry_peer, local_peer],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let mut packages = vec![install_package(
            "consumer",
            "registry+https://registry.npmjs.org",
            false,
        )];
        let mut warnings = vec![PeerWarning {
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            peer: "provider".to_string(),
            target: "provider".to_string(),
            required_range: "*".to_string(),
            resolved_version: None,
            optional: false,
        }];

        assert!(
            !snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );

        let peers = packages
            .iter()
            .filter(|package| package.name == "runtime")
            .collect::<Vec<_>>();
        assert_eq!(peers.len(), 1);
        let imported_wrapper = peers[0].wrapper_id_for_source().unwrap();
        let imported_provider = packages
            .iter()
            .find(|package| package.name == "provider")
            .expect("provider imported");
        assert_ne!(imported_wrapper, local_wrapper);
        assert_eq!(
            imported_provider.peers[0].target_wrapper_id.as_deref(),
            Some(imported_wrapper.as_str())
        );
    }

    #[test]
    fn root_provider_reconciliation_rejects_ambiguous_consumer_identity() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("package.json"), b"{}").unwrap();
        std::fs::create_dir_all(workspace.path().join("provider")).unwrap();
        std::fs::write(
            workspace.path().join("provider/package.json"),
            br#"{"name":"runtime","version":"1.0.0"}"#,
        )
        .unwrap();
        let project_dir = workspace.path().join("packages/app");
        std::fs::create_dir_all(&project_dir).unwrap();

        let provider = install_package("runtime", "directory+provider", true);
        let snapshot = RootProviderSnapshot::new(
            workspace.path(),
            vec![provider],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let registry_consumer =
            install_package("consumer", "registry+https://registry.npmjs.org", false);
        let local_consumer = install_package("consumer", "directory+consumer", false);
        let mut packages = vec![registry_consumer, local_consumer];
        let mut warnings = vec![PeerWarning {
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            peer: "runtime".to_string(),
            target: "runtime".to_string(),
            required_range: "*".to_string(),
            resolved_version: None,
            optional: false,
        }];

        assert!(
            snapshot
                .reconcile(
                    &project_dir,
                    &mut packages,
                    MemberPeerIssues {
                        warnings: &mut warnings,
                        conflicts: &mut Vec::new(),
                        declared: &HashSet::new(),
                    },
                )
                .is_empty()
        );
        assert_eq!(warnings.len(), 1);
        assert_eq!(packages.len(), 2);
        assert!(packages.iter().all(|package| package.peers.is_empty()));
    }

    #[test]
    fn workspace_fetch_hub_is_not_initialized_until_fresh_resolution_needs_it() {
        let coordinator = WorkspaceResolutionCoordinator::new(4, 4);

        assert!(!coordinator.fetch_overlap_hub_initialized());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_fetch_hub_initializes_when_fresh_resolution_requests_it() {
        let coordinator = WorkspaceResolutionCoordinator::new(4, 4);

        let _hub = coordinator.fetch_overlap_hub();

        assert!(coordinator.fetch_overlap_hub_initialized());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_waiters_fail_when_a_participant_exits_before_submission() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_union_at_unix(
            2,
            None,
            current_unix_timestamp(),
        ));
        let local = tokio::task::LocalSet::new();
        let (failed, waiter) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async { Err::<(), _>("pre-submit failure") })
                                .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                resolve_workspace_union(workspace_union_request())
                                    .await
                                    .map(|_| ())
                            })
                            .await
                        })
                    },
                )
            })
            .await;

        assert_eq!(failed.unwrap(), Err("pre-submit failure"));
        let error = waiter.unwrap().unwrap_err().to_string();
        assert!(error.contains("another workspace importer failed"));
    }

    /// Runs two union importers where the first fails before submitting,
    /// and returns the coordinator with that failure and its sibling's.
    async fn union_failure_and_its_follow_on()
    -> (Arc<WorkspaceResolutionCoordinator>, LpmError, LpmError) {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_union_at_unix(
            2,
            None,
            current_unix_timestamp(),
        ));
        let local = tokio::task::LocalSet::new();
        let (failed, waiter) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async {
                                Err::<(), _>(LpmError::NotFound("primary-pkg".into()))
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                resolve_workspace_union(workspace_union_request())
                                    .await
                                    .map(|_| ())
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        (
            coordinator,
            failed.unwrap().unwrap_err(),
            waiter.unwrap().unwrap_err(),
        )
    }

    async fn panics_before_submitting() -> Result<(), LpmError> {
        panic!("importer panicked before submitting to the union")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_importer_that_panics_before_submitting_is_the_failure_and_wakes_its_siblings() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_union_at_unix(
            2,
            None,
            current_unix_timestamp(),
        ));
        let mut importers = ImporterTasks::new();
        importers.spawn(
            0,
            Some((Arc::clone(&coordinator), 0)),
            scope(Arc::clone(&coordinator), 0, panics_before_submitting()),
        );
        importers.spawn(
            1,
            Some((Arc::clone(&coordinator), 1)),
            scope(Arc::clone(&coordinator), 1, async {
                resolve_workspace_union(workspace_union_request())
                    .await
                    .map(|_| ())
            }),
        );

        let mut kept = None;
        let mut failed = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while let Some((index, result)) = importers.join_next().await {
                if let Err(error) = result {
                    failed.push(index);
                    coordinator.keep_failure(&mut kept, index, error);
                }
            }
        })
        .await
        .expect("the importer waiting on the union is woken and finishes");

        failed.sort_unstable();
        assert_eq!(failed, [0, 1]);
        let kept = kept.expect("the panic is reported");
        assert_eq!(kept.error_code(), "internal", "{kept}");
        assert!(
            kept.to_string().contains("workspace install worker failed"),
            "the sibling's follow-on must not replace the panic: {kept}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_importer_that_failed_first_is_reported_whichever_error_arrives_first() {
        let (coordinator, primary, follow_on) = union_failure_and_its_follow_on().await;
        assert_eq!(follow_on.error_code(), "internal", "{follow_on}");
        let mut kept = None;
        coordinator.keep_failure(&mut kept, 1, follow_on);
        coordinator.keep_failure(&mut kept, 0, primary);
        assert_eq!(kept.unwrap().error_code(), "not_found");

        let (coordinator, primary, follow_on) = union_failure_and_its_follow_on().await;
        let mut kept = None;
        coordinator.keep_failure(&mut kept, 0, primary);
        coordinator.keep_failure(&mut kept, 1, follow_on);
        assert_eq!(kept.unwrap().error_code(), "not_found");
    }

    /// Says whether a watched value is still alive.
    type AliveCheck = Box<dyn Fn() -> bool + Send>;

    /// Counts allocator trims, and how many ran while a watched value was
    /// still alive.
    #[derive(Clone, Default)]
    struct TrimProbe {
        trims: Arc<std::sync::atomic::AtomicUsize>,
        trims_while_watched_alive: Arc<std::sync::atomic::AtomicUsize>,
        watched: Arc<std::sync::Mutex<Vec<AliveCheck>>>,
    }

    impl TrimProbe {
        fn trim(&self) -> AllocatorTrim {
            let probe = self.clone();
            Arc::new(move || {
                probe
                    .trims
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if probe.watched.lock().unwrap().iter().any(|alive| alive()) {
                    probe
                        .trims_while_watched_alive
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
        }

        fn watch<T: Send + Sync + 'static>(&self, value: &Arc<T>) {
            let weak = Arc::downgrade(value);
            self.watched
                .lock()
                .unwrap()
                .push(Box::new(move || weak.upgrade().is_some()));
        }

        fn trims(&self) -> usize {
            self.trims.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn trims_while_watched_alive(&self) -> usize {
            self.trims_while_watched_alive
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn fact_cache_routes(coordinator: &WorkspaceResolutionCoordinator) -> usize {
        coordinator.caches.fact_caches.lock().unwrap().len()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_trims_the_allocator_once_the_last_projection_is_dropped() {
        let probe = TrimProbe::default();
        let coordinator = Arc::new(
            WorkspaceResolutionCoordinator::new_union_at_unix(2, None, current_unix_timestamp())
                .with_union_allocator_trim(probe.trim()),
        );
        let route = || lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let (first, second) = workspace_union_resolutions(&coordinator, route(), route()).await;
        for resolution in [&first, &second] {
            let WorkspaceUnionResolution::Projected(projection) = resolution else {
                panic!("both importers should project the union");
            };
            probe.watch(&projection.result.cache);
        }

        assert_eq!(
            probe.trims(),
            0,
            "trimmed while every projection still held the metadata"
        );
        drop(first);
        assert_eq!(
            probe.trims(),
            0,
            "trimmed while one projection still held the metadata"
        );
        drop(second);
        assert_eq!(
            probe.trims(),
            1,
            "the last projection's drop must trim exactly once"
        );
        assert_eq!(
            probe.trims_while_watched_alive(),
            0,
            "the trim ran before the union's metadata was gone"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn isolated_union_importers_clear_the_fact_caches_and_trim_once_both_are_done() {
        let probe = TrimProbe::default();
        let coordinator = Arc::new(
            WorkspaceResolutionCoordinator::new_union_at_unix(2, None, current_unix_timestamp())
                .with_union_allocator_trim(probe.trim()),
        );
        let (first_route, second_route) = (
            credentialed_route_table("first-token"),
            credentialed_route_table("second-token"),
        );
        let (first, second) =
            workspace_union_resolutions(&coordinator, first_route.clone(), second_route.clone())
                .await;
        for resolution in [&first, &second] {
            assert!(
                matches!(
                    resolution,
                    WorkspaceUnionResolution::Isolated {
                        release: Some(_),
                        ..
                    }
                ),
                "an importer resolving on its own must hold the union's release",
            );
        }
        // Each importer then resolves on its own, through its route's fact cache.
        for route in [&first_route, &second_route] {
            let route_key = route.workspace_resolution_key().unwrap();
            probe.watch(&coordinator.caches.fact_cache_for(&route_key));
        }
        assert_eq!(fact_cache_routes(&coordinator), 2);

        drop(first);
        assert_eq!(
            probe.trims(),
            0,
            "trimmed while one importer was still resolving"
        );
        assert_eq!(fact_cache_routes(&coordinator), 2);
        drop(second);
        assert_eq!(probe.trims(), 1);
        assert_eq!(
            fact_cache_routes(&coordinator),
            0,
            "the fact caches outlived every importer's resolution"
        );
        assert_eq!(
            probe.trims_while_watched_alive(),
            0,
            "the trim ran while a fact cache was still held"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_projects_importers_with_matching_credentials() {
        let route_table = credentialed_route_table("shared-token");

        let (first, second) =
            workspace_union_results_for_routes(route_table.clone(), route_table).await;

        assert!(first.is_some());
        assert!(second.is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_logs_when_different_credentials_isolate_importers() {
        let output = TraceBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_level(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let (first, second) = workspace_union_results_for_routes(
            credentialed_route_table("first-token"),
            credentialed_route_table("second-token"),
        )
        .with_subscriber(subscriber)
        .await;

        assert!(first.is_none());
        assert!(second.is_none());
        let rendered = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            rendered
                .matches("reason=\"singleton-equivalence-group\"")
                .count(),
            2,
            "{rendered}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_projects_importers_with_matching_tls_and_isolates_distinct_tls() {
        let tls_route = tls_customized_route_table();
        let (first, second) =
            workspace_union_results_for_routes(tls_route.clone(), tls_route.clone()).await;
        assert!(first.is_some());
        assert!(second.is_some());

        let default_route =
            lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let (isolated_first, isolated_second) =
            workspace_union_results_for_routes(tls_route, default_route).await;
        assert!(isolated_first.is_none());
        assert!(isolated_second.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn workspace_union_logs_when_route_key_is_unavailable() {
        let output = TraceBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_level(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let route_table = unshareable_tls_route_table();
        let (first, second) = workspace_union_results_for_routes(route_table.clone(), route_table)
            .with_subscriber(subscriber)
            .await;

        assert!(first.is_none());
        assert!(second.is_none());
        let rendered = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            rendered.matches("reason=\"route-key-unavailable\"").count(),
            2,
            "{rendered}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_workspace_importers_share_only_the_base_fact_cache() {
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let (first, second) = fact_caches_for_resolution_importers(route_table).await;
        let first = first.unwrap();
        let second = second.unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn npm_auth_token_does_not_isolate_workspace_fact_caches() {
        let (first, second) =
            fact_caches_for_resolution_importers(default_route_table_with_npm_auth()).await;
        let first = first.unwrap();
        let second = second.unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_provider_workspace_importers_share_only_the_base_fact_cache() {
        let coordinator = Arc::new(WorkspaceRootProviderCoordinator::new());
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let local = tokio::task::LocalSet::new();
        let (root, member) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        let route_table = route_table.clone();
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, true, async {
                                Ok::<_, ()>(resolver_fact_cache_for_importer(&route_table))
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, false, async {
                                Ok::<_, ()>(resolver_fact_cache_for_importer(&route_table))
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        let root = root.unwrap().unwrap().unwrap();
        let member = member.unwrap().unwrap().unwrap();

        assert!(Arc::ptr_eq(&root, &member));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_workspace_importers_share_one_metadata_permit_pool() {
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let (first, second) = metadata_concurrency_for_resolution_importers(route_table, 16).await;
        let first = first.unwrap();
        let second = second.unwrap();

        assert!(first.shares_pool_with(&second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn npm_auth_token_does_not_isolate_workspace_metadata_permit_pool() {
        let (first, second) =
            metadata_concurrency_for_resolution_importers(default_route_table_with_npm_auth(), 16)
                .await;
        let first = first.unwrap();
        let second = second.unwrap();

        assert!(first.shares_pool_with(&second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_provider_workspace_importers_share_one_metadata_permit_pool() {
        let coordinator = Arc::new(WorkspaceRootProviderCoordinator::new());
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let local = tokio::task::LocalSet::new();
        let (root, member) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        let route_table = route_table.clone();
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, true, async {
                                Ok::<_, ()>(resolver_metadata_concurrency_for_importer(
                                    &route_table,
                                    16,
                                ))
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, false, async {
                                Ok::<_, ()>(resolver_metadata_concurrency_for_importer(
                                    &route_table,
                                    16,
                                ))
                            })
                            .await
                        })
                    },
                )
            })
            .await;
        let root = root.unwrap().unwrap().unwrap();
        let member = member.unwrap().unwrap().unwrap();

        assert!(root.shares_pool_with(&member));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn importer_with_a_different_fanout_keeps_its_own_permit_pool() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(1, 1));
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let (first, second) = scope(coordinator, 0, async {
            let first = resolver_metadata_concurrency_for_importer(&route_table, 16);
            let second = resolver_metadata_concurrency_for_importer(&route_table, 32);
            Ok::<_, ()>((first, second))
        })
        .await
        .unwrap();

        assert!(first.is_some());
        assert!(second.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolution_importers_share_the_command_release_age_reference() {
        const REFERENCE_UNIX: i64 = 1_800_000_000;
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_at_unix(
            2,
            2,
            REFERENCE_UNIX,
        ));
        let local = tokio::task::LocalSet::new();
        let (first, second) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 0, async {
                                Ok::<_, ()>(release_age_reference_unix())
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            scope(coordinator, 1, async {
                                Ok::<_, ()>(release_age_reference_unix())
                            })
                            .await
                        })
                    },
                )
            })
            .await;

        assert_eq!(
            (first.unwrap().unwrap(), second.unwrap().unwrap()),
            (Some(REFERENCE_UNIX), Some(REFERENCE_UNIX))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_provider_importers_share_the_command_release_age_reference() {
        const REFERENCE_UNIX: i64 = 1_800_000_000;
        let coordinator = Arc::new(WorkspaceRootProviderCoordinator::new_at_unix(
            REFERENCE_UNIX,
        ));
        let local = tokio::task::LocalSet::new();
        let (root, member) = local
            .run_until(async {
                tokio::join!(
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, true, async {
                                Ok::<_, ()>(release_age_reference_unix())
                            })
                            .await
                        })
                    },
                    {
                        let coordinator = Arc::clone(&coordinator);
                        tokio::task::spawn_local(async move {
                            root_provider_scope(coordinator, false, async {
                                Ok::<_, ()>(release_age_reference_unix())
                            })
                            .await
                        })
                    },
                )
            })
            .await;

        assert_eq!(
            (root.unwrap().unwrap(), member.unwrap().unwrap()),
            (Some(REFERENCE_UNIX), Some(REFERENCE_UNIX))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn matching_custom_route_workspace_importers_share_partitioned_fact_cache_and_isolate_distinct_routes()
     {
        fn no_env(_name: &str) -> Option<String> {
            None
        }

        let npmrc_a = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry-a.example.test\n",
            "test",
            &no_env,
        );
        let route_a =
            lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_a).unwrap();
        let npmrc_b = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry-b.example.test\n",
            "test",
            &no_env,
        );
        let route_b =
            lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_b).unwrap();

        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(3, 3));
        let (a1, a2, b1) = scope(Arc::clone(&coordinator), 0, async {
            let a1 = resolver_fact_cache_for_importer(&route_a).expect("shared custom cache");
            let a2 = resolver_fact_cache_for_importer(&route_a).expect("shared custom cache");
            let b1 = resolver_fact_cache_for_importer(&route_b).expect("distinct custom cache");
            Ok::<_, ()>((a1, a2, b1))
        })
        .await
        .unwrap();

        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_workspace_importers_have_no_shared_base_fact_cache() {
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Proxy);
        let (first, second) = fact_caches_for_resolution_importers(route_table).await;

        assert!(first.is_none());
        assert!(second.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn matching_custom_route_workspace_importers_share_partitioned_metadata_permit_pool_and_isolate_distinct_routes()
     {
        fn no_env(_name: &str) -> Option<String> {
            None
        }

        let npmrc_a = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry-a.example.test\n",
            "test",
            &no_env,
        );
        let route_a =
            lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_a).unwrap();
        let npmrc_b = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry-b.example.test\n",
            "test",
            &no_env,
        );
        let route_b =
            lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_b).unwrap();

        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(3, 3));
        let (a1, a2, b1) = scope(Arc::clone(&coordinator), 0, async {
            let a1 = resolver_metadata_concurrency_for_importer(&route_a, 16)
                .expect("shared custom permit pool");
            let a2 = resolver_metadata_concurrency_for_importer(&route_a, 16)
                .expect("shared custom permit pool");
            let b1 = resolver_metadata_concurrency_for_importer(&route_b, 16)
                .expect("distinct custom permit pool");
            Ok::<_, ()>((a1, a2, b1))
        })
        .await
        .unwrap();

        assert!(a1.shares_pool_with(&a2));
        assert!(!a1.shares_pool_with(&b1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_workspace_importers_have_no_shared_metadata_permit_pool() {
        let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Proxy);
        let (first, second) = metadata_concurrency_for_resolution_importers(route_table, 16).await;

        assert!(first.is_none());
        assert!(second.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_resolution_progresses_when_members_are_polled_first() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), b"{}").unwrap();
        for limit in 1..=3 {
            let root_index = limit + 1;
            let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_with_root_at_unix(
                root_index + 1,
                limit,
                root_index,
                1_800_000_000,
            ));
            let mut members = (0..root_index)
                .map(|index| {
                    let coordinator = Arc::clone(&coordinator);
                    Box::pin(scope(Arc::clone(&coordinator), index, async move {
                        coordinator.wait_for_root_providers().await
                    }))
                })
                .collect::<Vec<_>>();
            for member in &mut members {
                assert!(futures::poll!(member.as_mut()).is_pending());
            }

            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                scope(Arc::clone(&coordinator), root_index, async {
                    coordinator.publish_root_providers(RootProviderSnapshot::new(
                        project.path(),
                        Vec::new(),
                        &[],
                        InstallOmitPolicy::default(),
                        &HashSet::new(),
                        &HashSet::new(),
                    ));
                    Ok::<_, LpmError>(())
                }),
            )
            .await
            .expect("members waiting for root providers must not prevent root resolution")
            .unwrap();
            for member in members {
                assert!(member.await.unwrap().is_some());
            }
            assert_eq!(coordinator.resolution_permits.available_permits(), limit);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_reservation_counts_toward_the_resolution_limit() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_with_root_at_unix(
            3,
            2,
            2,
            1_800_000_000,
        ));
        let first = coordinator.enter(0).await;
        let mut second = Box::pin(coordinator.enter(1));
        assert!(futures::poll!(second.as_mut()).is_pending());
        let root = coordinator.enter(2).await;
        assert!(futures::poll!(second.as_mut()).is_pending());
        root.finish_resolution();
        let second = second.await;
        assert_eq!(coordinator.resolution_permits.available_permits(), 0);
        first.finish_resolution();
        second.finish_resolution();
        assert_eq!(coordinator.resolution_permits.available_permits(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn root_failure_releases_members_polled_before_the_root() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new_with_root_at_unix(
            3,
            2,
            2,
            1_800_000_000,
        ));
        let mut members = (0..2)
            .map(|index| {
                let coordinator = Arc::clone(&coordinator);
                Box::pin(scope(Arc::clone(&coordinator), index, async move {
                    coordinator.wait_for_root_providers().await
                }))
            })
            .collect::<Vec<_>>();
        for member in &mut members {
            assert!(futures::poll!(member.as_mut()).is_pending());
        }
        assert_eq!(
            scope(Arc::clone(&coordinator), 2, async {
                Err::<(), _>("root resolution failed")
            })
            .await,
            Err("root resolution failed")
        );
        for member in members {
            let error = member.await.err().expect("root failure reaches the member");
            assert!(
                error
                    .to_string()
                    .contains("workspace root resolution failed")
            );
        }
        assert_eq!(coordinator.resolution_permits.available_permits(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn importer_enters_commit_without_waiting_for_other_importers() {
        let projects = tempfile::tempdir().unwrap();
        let first_project = projects.path().join("first");
        let second_project = projects.path().join("second");
        for project in [&first_project, &second_project] {
            std::fs::create_dir_all(project).unwrap();
            std::fs::write(project.join("package.json"), b"{}").unwrap();
        }
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        let project_state = Arc::new(
            super::super::workspace_project_state::WorkspaceProjectStateCoordinator::new(2),
        );
        let first_committed = Arc::new(Notify::new());
        let second_may_prepare = Arc::new(Notify::new());
        let second_resolved = Arc::new(Notify::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let local = tokio::task::LocalSet::new();

        local
            .run_until(async {
                let first = {
                    let coordinator = Arc::clone(&coordinator);
                    let first_committed = Arc::clone(&first_committed);
                    let events = Arc::clone(&events);
                    let first_project = first_project.clone();
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        super::super::workspace_project_state::scope(
                            project_state,
                            0,
                            scope(coordinator, 0, async {
                                events.lock().unwrap().push("first-resolved");
                                finish_resolution();
                                events.lock().unwrap().push("first-prepared");
                                super::super::workspace_project_state::enter(&first_project)
                                    .unwrap();
                                enter_commit();
                                events.lock().unwrap().push("first-commit");
                                first_committed.notify_one();
                                Ok::<_, ()>(())
                            }),
                        )
                        .await
                    })
                };
                let second = {
                    let coordinator = Arc::clone(&coordinator);
                    let second_may_prepare = Arc::clone(&second_may_prepare);
                    let second_resolved = Arc::clone(&second_resolved);
                    let events = Arc::clone(&events);
                    let second_project = second_project.clone();
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        super::super::workspace_project_state::scope(
                            project_state,
                            1,
                            scope(coordinator, 1, async {
                                events.lock().unwrap().push("second-resolved");
                                second_resolved.notify_one();
                                second_may_prepare.notified().await;
                                finish_resolution();
                                events.lock().unwrap().push("second-prepared");
                                super::super::workspace_project_state::enter(&second_project)
                                    .unwrap();
                                enter_commit();
                                events.lock().unwrap().push("second-commit");
                                Ok::<_, ()>(())
                            }),
                        )
                        .await
                    })
                };

                second_resolved.notified().await;
                tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    first_committed.notified(),
                )
                .await
                .expect("the first importer must enter commit independently");
                second_may_prepare.notify_one();
                first.await.unwrap().unwrap();
                second.await.unwrap().unwrap();
            })
            .await;

        let events = events.lock().unwrap();
        let first_commit = events
            .iter()
            .position(|event| *event == "first-commit")
            .unwrap();
        let second_prepare = events
            .iter()
            .position(|event| *event == "second-prepared")
            .unwrap();
        assert!(
            first_commit < second_prepare,
            "the first importer must commit before the second is allowed to prepare: {events:?}"
        );
        project_state.commit();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn later_importer_materialization_waits_for_its_predecessor() {
        let projects = tempfile::tempdir().unwrap();
        let first_project = projects.path().join("first");
        let second_project = projects.path().join("second");
        for project in [&first_project, &second_project] {
            std::fs::create_dir_all(project).unwrap();
            std::fs::write(project.join("package.json"), b"{}").unwrap();
        }
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        let project_state = Arc::new(
            super::super::workspace_project_state::WorkspaceProjectStateCoordinator::new(2),
        );
        let first_may_finish_materialization = Arc::new(Notify::new());
        let second_started_waiting = Arc::new(Notify::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let local = tokio::task::LocalSet::new();

        local
            .run_until(async {
                let first = {
                    let coordinator = Arc::clone(&coordinator);
                    let first_may_finish_materialization =
                        Arc::clone(&first_may_finish_materialization);
                    let events = Arc::clone(&events);
                    let first_project = first_project.clone();
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        super::super::workspace_project_state::scope(
                            project_state,
                            0,
                            scope(coordinator, 0, async {
                                finish_resolution();
                                wait_for_materialization().await;
                                events.lock().unwrap().push("first-materializing");
                                first_may_finish_materialization.notified().await;
                                super::super::workspace_project_state::enter(&first_project)
                                    .unwrap();
                                enter_commit();
                                events.lock().unwrap().push("first-commit");
                                Ok::<_, ()>(())
                            }),
                        )
                        .await
                    })
                };
                let second = {
                    let coordinator = Arc::clone(&coordinator);
                    let second_started_waiting = Arc::clone(&second_started_waiting);
                    let events = Arc::clone(&events);
                    let second_project = second_project.clone();
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        super::super::workspace_project_state::scope(
                            project_state,
                            1,
                            scope(coordinator, 1, async {
                                finish_resolution();
                                second_started_waiting.notify_one();
                                wait_for_materialization().await;
                                events.lock().unwrap().push("second-materializing");
                                super::super::workspace_project_state::enter(&second_project)
                                    .unwrap();
                                enter_commit();
                                events.lock().unwrap().push("second-commit");
                                Ok::<_, ()>(())
                            }),
                        )
                        .await
                    })
                };

                second_started_waiting.notified().await;
                tokio::task::yield_now().await;
                assert_eq!(*events.lock().unwrap(), vec!["first-materializing"]);
                first_may_finish_materialization.notify_one();
                first.await.unwrap().unwrap();
                second.await.unwrap().unwrap();
            })
            .await;

        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "first-materializing",
                "first-commit",
                "second-materializing",
                "second-commit"
            ]
        );
        project_state.commit();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_importer_that_finishes_without_committing_releases_its_successor() {
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        scope(Arc::clone(&coordinator), 0, async { Ok::<_, ()>(()) })
            .await
            .unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            scope(Arc::clone(&coordinator), 1, async {
                finish_resolution();
                wait_for_materialization().await;
                enter_commit();
                Ok::<_, ()>(())
            }),
        )
        .await
        .expect("an up-to-date importer must not block the importer after it")
        .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn preparation_failure_rolls_back_an_importer_that_entered_commit() {
        let projects = tempfile::tempdir().unwrap();
        let first_project = projects.path().join("first");
        std::fs::create_dir_all(first_project.join("node_modules/old-package")).unwrap();
        std::fs::write(first_project.join("package.json"), b"{}").unwrap();
        let coordinator = Arc::new(WorkspaceResolutionCoordinator::new(2, 2));
        let project_state = Arc::new(
            super::super::workspace_project_state::WorkspaceProjectStateCoordinator::new(2),
        );
        let second_failed = Arc::new(Notify::new());
        let local = tokio::task::LocalSet::new();

        local
            .run_until(async {
                let first = {
                    let coordinator = Arc::clone(&coordinator);
                    let first_project = first_project.clone();
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        super::super::workspace_project_state::scope(
                            project_state,
                            0,
                            scope(coordinator, 0, async {
                                finish_resolution();
                                super::super::workspace_project_state::enter(&first_project)
                                    .unwrap();
                                enter_commit();
                                std::fs::create_dir_all(
                                    first_project.join("node_modules/new-package"),
                                )
                                .unwrap();
                                Ok::<_, &'static str>(())
                            }),
                        )
                        .await
                    })
                };
                let second = {
                    let coordinator = Arc::clone(&coordinator);
                    let second_failed = Arc::clone(&second_failed);
                    let project_state = Arc::clone(&project_state);
                    tokio::task::spawn_local(async move {
                        let result = super::super::workspace_project_state::scope(
                            project_state,
                            1,
                            scope(coordinator, 1, async { Err::<(), _>("resolve failed") }),
                        )
                        .await;
                        second_failed.notify_one();
                        result
                    })
                };

                second_failed.notified().await;
                assert_eq!(second.await.unwrap(), Err("resolve failed"));
                first.await.unwrap().unwrap();
            })
            .await;

        assert!(project_state.rollback().is_empty());
        assert!(first_project.join("node_modules/old-package").is_dir());
        assert!(!first_project.join("node_modules/new-package").exists());
    }

    #[test]
    fn workspace_union_group_key_separates_same_version_local_overrides_with_distinct_dirs_or_protocols()
     {
        let route = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct)
            .workspace_resolution_key()
            .expect("direct route key");
        let make_key = |dir: &str, is_link: bool| WorkspaceUnionGroupKey {
            overrides: "same-fingerprint".to_string(),
            local_override_targets: vec![(
                "ms".to_string(),
                "ms".to_string(),
                "2.1.98".to_string(),
                PathBuf::from(dir),
                is_link,
            )],
            policy: "default".to_string(),
            auto_install_peers: true,
            include_optional_dependencies: true,
            npm_fanout: 4,
            route: route.clone(),
            target_platform: lpm_common::platform::TargetPlatform::host(),
        };

        let member_a_file = make_key("/repo/packages/a/shims/ms", false);
        let member_b_file = make_key("/repo/packages/b/shims/ms", false);
        let member_a_link = make_key("/repo/packages/a/shims/ms", true);
        let member_a_same = make_key("/repo/packages/a/shims/ms", false);

        assert_ne!(
            member_a_file, member_b_file,
            "members with same-version local overrides in different folders must not share a union group"
        );
        assert_ne!(
            member_a_file, member_a_link,
            "members with different local override protocols (file: vs link:) must not share a union group"
        );
        assert_eq!(member_a_file, member_a_same);
    }

    #[test]
    fn root_provider_fingerprint_v3_ignores_omit_policy_and_unrelated_root_deps_but_tracks_used_peers()
     {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("package.json"),
            r#"{"name":"root","private":true,"dependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();

        let make_pkg = |name: &str, version: &str, is_root: bool| -> InstallPackage {
            let mut pkg = install_package(name, "registry+https://registry.npmjs.org", is_root);
            pkg.version = version.to_string();
            pkg.integrity = Some(format!("sha512-{name}-{version}"));
            pkg
        };

        let react_18 = make_pkg("react", "18.2.0", true);
        let lodash_4 = make_pkg("lodash", "4.17.21", true);

        let snap_default = RootProviderSnapshot::new(
            workspace.path(),
            vec![react_18.clone()],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let snap_prod = RootProviderSnapshot::new(
            workspace.path(),
            vec![react_18.clone()],
            &[],
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            &HashSet::new(),
            &HashSet::new(),
        );

        let used_react = BTreeSet::from(["react".to_string()]);
        let fp_default = snap_default
            .fingerprint_source
            .fingerprint_for_peers(&used_react);
        let fp_prod = snap_prod
            .fingerprint_source
            .fingerprint_for_peers(&used_react);
        assert_eq!(
            fp_default, fp_prod,
            "omit_policy differences must not invalidate the peer-scoped root provider fingerprint"
        );
        assert!(fp_default.starts_with("v3:react:sha256-"), "{fp_default}");

        // Adding an unrelated root dependency and rewriting root package.json must keep the
        // fingerprint identical for members that only consume `react`.
        std::fs::write(
            workspace.path().join("package.json"),
            r#"{"name":"root","private":true,"dependencies":{"react":"^18.0.0","lodash":"^4.17.21"}}"#,
        )
        .unwrap();
        let snap_with_lodash = RootProviderSnapshot::new(
            workspace.path(),
            vec![react_18, lodash_4],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(
            snap_with_lodash
                .fingerprint_source
                .fingerprint_for_peers(&used_react),
            fp_default,
            "unrelated root manifest edits and dependencies must not change peer fingerprint"
        );

        // Upgrading the actually-used peer provider MUST change the fingerprint.
        let react_19 = make_pkg("react", "19.0.0", true);
        let snap_react_19 = RootProviderSnapshot::new(
            workspace.path(),
            vec![react_19],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_ne!(
            snap_react_19
                .fingerprint_source
                .fingerprint_for_peers(&used_react),
            fp_default,
            "upgrading a consumed root peer provider must invalidate the fingerprint"
        );
    }

    #[test]
    fn root_provider_fingerprint_v3_tracks_aliased_transitive_deps_and_local_exposed_peers() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("package.json"),
            r#"{"name":"root","private":true,"dependencies":{"react":"^18.0.0","local-host":"file:./local-host"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(workspace.path().join("local-host")).unwrap();
        std::fs::write(
            workspace.path().join("local-host/package.json"),
            r#"{"name":"local-host","version":"1.0.0","dependencies":{"exposed-peer":"^1.0.0"}}"#,
        )
        .unwrap();

        let make_pkg =
            |name: &str, version: &str, integrity: &str, is_root: bool| -> InstallPackage {
                let mut pkg = install_package(name, "registry+https://registry.npmjs.org", is_root);
                pkg.version = version.to_string();
                pkg.integrity = Some(integrity.to_string());
                pkg
            };

        // Case 1: react -> renamed: npm:actual@1.0.0 -> child@1.0.0 (mutating `child` MUST change v3 fingerprint).
        let build_aliased_snapshot = |child_integrity: &str| {
            let mut react = make_pkg("react", "18.2.0", "sha512-react", true);
            react
                .dependencies
                .push(("renamed".to_string(), "1.0.0".to_string()));
            react
                .aliases
                .insert("renamed".to_string(), "actual".to_string());
            let mut actual = make_pkg("actual", "1.0.0", "sha512-actual", false);
            actual
                .dependencies
                .push(("child".to_string(), "1.0.0".to_string()));
            let child = make_pkg("child", "1.0.0", child_integrity, false);
            let exposed_peer = make_pkg("exposed-peer", "1.0.0", "sha512-exposed-1", false);
            RootProviderSnapshot::new(
                workspace.path(),
                vec![react, actual, child, exposed_peer],
                &[],
                InstallOmitPolicy::default(),
                &HashSet::new(),
                &HashSet::new(),
            )
        };

        let used_react = BTreeSet::from(["react".to_string()]);
        let fp_child_a = build_aliased_snapshot("sha512-child-a")
            .fingerprint_source
            .fingerprint_for_peers(&used_react);
        let fp_child_b = build_aliased_snapshot("sha512-child-b")
            .fingerprint_source
            .fingerprint_for_peers(&used_react);
        assert_ne!(
            fp_child_a, fp_child_b,
            "v3 fingerprint must traverse aliased dependency edges (`renamed` -> `actual` -> `child`)"
        );

        // Case 2: `exposed-peer` is not in root's direct dependencies (exposed via local-host),
        // yet mutating `exposed-peer` MUST change a consumer's v3 fingerprint for `exposed-peer`.
        let used_exposed = BTreeSet::from(["exposed-peer".to_string()]);
        let snap_exposed_1 = RootProviderSnapshot::new(
            workspace.path(),
            vec![make_pkg("exposed-peer", "1.0.0", "sha512-exposed-1", false)],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let snap_exposed_2 = RootProviderSnapshot::new(
            workspace.path(),
            vec![make_pkg("exposed-peer", "1.0.1", "sha512-exposed-2", false)],
            &[],
            InstallOmitPolicy::default(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_ne!(
            snap_exposed_1
                .fingerprint_source
                .fingerprint_for_peers(&used_exposed),
            snap_exposed_2
                .fingerprint_source
                .fingerprint_for_peers(&used_exposed),
            "v3 fingerprint must track peers exposed via root local/workspace deps even when not in direct"
        );

        // Legacy unversioned v2 lockfiles written under default omit policy must still match
        // under `--prod` and `--omit=optional`, while mutating the root peer still invalidates.
        let legacy_v2_default_fp = root_provider_fingerprint(
            br#"{"name":"ws-root","private":true,"dependencies":{"react":"18.2.0"}}"#,
            &[ProviderIdentity {
                name: "react".to_string(),
                version: "18.2.0".to_string(),
                source: "registry+https://registry.npmjs.org".to_string(),
            }],
            &[],
            &[],
            InstallOmitPolicy::default(),
        );
        let prod_source = RootProviderFingerprintSource::new(
            br#"{"name":"ws-root","private":true,"dependencies":{"react":"18.2.0"}}"#,
            vec![ProviderIdentity {
                name: "react".to_string(),
                version: "18.2.0".to_string(),
                source: "registry+https://registry.npmjs.org".to_string(),
            }],
            Vec::new(),
            Vec::new(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
        );
        assert_eq!(
            prod_source
                .fingerprint_matching(Some(&legacy_v2_default_fp))
                .as_ref(),
            legacy_v2_default_fp.as_str(),
            "legacy v2 fingerprint written under default policy must match under --prod"
        );
        let omit_opt_source = RootProviderFingerprintSource::new(
            br#"{"name":"ws-root","private":true,"dependencies":{"react":"18.2.0"}}"#,
            vec![ProviderIdentity {
                name: "react".to_string(),
                version: "18.2.0".to_string(),
                source: "registry+https://registry.npmjs.org".to_string(),
            }],
            Vec::new(),
            Vec::new(),
            InstallOmitPolicy {
                dev: false,
                optional: true,
            },
        );
        assert_eq!(
            omit_opt_source
                .fingerprint_matching(Some(&legacy_v2_default_fp))
                .as_ref(),
            legacy_v2_default_fp.as_str(),
            "legacy v2 fingerprint written under default policy must match under --omit=optional"
        );
        let mutated_prod_source = RootProviderFingerprintSource::new(
            br#"{"name":"ws-root","private":true,"dependencies":{"react":"18.3.0"}}"#,
            vec![ProviderIdentity {
                name: "react".to_string(),
                version: "18.3.0".to_string(),
                source: "registry+https://registry.npmjs.org".to_string(),
            }],
            Vec::new(),
            Vec::new(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
        );
        assert_ne!(
            mutated_prod_source
                .fingerprint_matching(Some(&legacy_v2_default_fp))
                .as_ref(),
            legacy_v2_default_fp.as_str(),
            "mutated root provider must still invalidate legacy v2 fingerprint"
        );
    }
}
