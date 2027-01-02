use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::Hash;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use lpm_common::LpmError;
use tokio::sync::{Mutex, Notify, OnceCell, Semaphore};
use tracing::Instrument as _;

#[derive(Debug)]
pub(super) struct Coordinated<T> {
    pub(super) value: T,
    pub(super) performed: bool,
}

type SharedOperation<T, E> = Arc<OnceCell<Result<T, E>>>;

pub(super) struct SingleFlight<K, T, E> {
    entries: Mutex<HashMap<K, SharedOperation<T, E>>>,
}

impl<K, T, E> Default for SingleFlight<K, T, E> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, T, E> SingleFlight<K, T, E>
where
    K: Eq + Hash,
    T: Clone,
    E: Clone,
{
    pub(super) async fn run<F, Fut>(&self, key: K, operation: F) -> Result<Coordinated<T>, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let cell = {
            let mut entries = self.entries.lock().await;
            Arc::clone(
                entries
                    .entry(key)
                    .or_insert_with(|| Arc::new(OnceCell::new())),
            )
        };
        let performed = AtomicBool::new(false);
        let performed_by_this_request = &performed;
        let result = cell
            .get_or_init(|| async move {
                performed_by_this_request.store(true, Ordering::Relaxed);
                operation().await
            })
            .await
            .clone();
        result.map(|value| Coordinated {
            value,
            performed: performed.load(Ordering::Relaxed),
        })
    }
}

/// A materialization failure as every importer that shares the work
/// reports it: with the original error's code and message.
#[derive(Clone, Debug)]
enum SharedMaterializationError {
    /// An error whose variant carries only its message.
    Message {
        variant: fn(String) -> LpmError,
        message: Arc<str>,
    },
    Io {
        kind: std::io::ErrorKind,
        message: Arc<str>,
    },
    Json(Arc<str>),
    IntegrityMismatch {
        subject: Option<Arc<str>>,
        expected: Arc<str>,
        actual: Arc<str>,
    },
    ExitCode(i32),
    Interrupted {
        message: Arc<str>,
        exit_code: i32,
    },
}

macro_rules! shared_materialization_error {
    ($error:expr, [$($variant:ident),* $(,)?]) => {
        match $error {
            $(LpmError::$variant(message) => SharedMaterializationError::Message {
                variant: LpmError::$variant,
                message: Arc::from(message),
            },)*
            LpmError::Io(error) => SharedMaterializationError::Io {
                kind: error.kind(),
                message: Arc::from(error.to_string()),
            },
            LpmError::Json(error) => SharedMaterializationError::Json(Arc::from(error.to_string())),
            LpmError::IntegrityMismatch {
                subject,
                expected,
                actual,
            } => SharedMaterializationError::IntegrityMismatch {
                subject: subject.map(Arc::from),
                expected: Arc::from(expected),
                actual: Arc::from(actual),
            },
            LpmError::ExitCode(code) => SharedMaterializationError::ExitCode(code),
            LpmError::Interrupted { message, exit_code } => SharedMaterializationError::Interrupted {
                message: Arc::from(message),
                exit_code,
            },
            // Materialization raises none of the structured errors; one that
            // gets here is a variant this mirror is missing.
            error => SharedMaterializationError::Message {
                variant: LpmError::Internal,
                message: Arc::from(format!(
                    "shared materialization failed with an error it can't share ({}): {error}",
                    error.error_code()
                )),
            },
        }
    };
}

impl From<LpmError> for SharedMaterializationError {
    fn from(error: LpmError) -> Self {
        shared_materialization_error!(
            error,
            [
                InvalidPackageName,
                InvalidIntegrity,
                InvalidVersion,
                InvalidVersionRange,
                Registry,
                PublicationUnavailable,
                PeerDependency,
                Network,
                CredentialStorage,
                CredentialStorageLocked,
                Forbidden,
                NotFound,
                Script,
                Cert,
                LpmHome,
                Sandbox,
                Tunnel,
                Proxy,
                Store,
                ProjectFile,
                ProjectLayout,
                Task,
                Plugin,
                Engine,
                Workspace,
                Global,
                Patch,
                Dev,
                Release,
                Migrate,
                Deploy,
                Runtime,
                Audit,
                Exec,
                Lockfile,
                PackageJson,
                Config,
                Hosts,
                Ports,
                Query,
                Ambiguous,
                ReviewRequired,
                Internal,
                Archive,
                DependencySource,
                SourcePackage,
                InstallPolicy,
                Skills,
                Swift,
                Mcp,
                Publish,
                VersionExists,
                ProvenanceSigning,
                Oidc,
                NativeApproval,
                BrowserAuth,
                Tidy,
                CredentialRequired,
                ConfirmationDeclined,
            ]
        )
    }
}

impl From<SharedMaterializationError> for LpmError {
    fn from(error: SharedMaterializationError) -> Self {
        match error {
            SharedMaterializationError::Message { variant, message } => {
                variant(message.to_string())
            }
            SharedMaterializationError::Io { kind, message } => {
                LpmError::Io(std::io::Error::new(kind, message.to_string()))
            }
            SharedMaterializationError::Json(message) => LpmError::Json(
                <serde_json::Error as serde::de::Error>::custom(message.to_string()),
            ),
            SharedMaterializationError::IntegrityMismatch {
                subject,
                expected,
                actual,
            } => LpmError::IntegrityMismatch {
                subject: subject.as_deref().map(str::to_owned),
                expected: expected.to_string(),
                actual: actual.to_string(),
            },
            SharedMaterializationError::ExitCode(code) => LpmError::ExitCode(code),
            SharedMaterializationError::Interrupted { message, exit_code } => {
                LpmError::Interrupted {
                    message: message.to_string(),
                    exit_code,
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct ObjectValidation {
    pub(super) reusable: Option<lpm_store::v2::ReusableObject>,
    pub(super) timings: lpm_store::v2::ReusableObjectCheckTimings,
}

#[derive(Clone)]
pub(super) struct ObjectValidationSnapshot {
    results: Arc<dashmap::DashMap<String, ObjectValidation>>,
    pub(super) performed_count: usize,
    pub(super) performed_hit_count: usize,
    pub(super) concurrency: usize,
    pub(super) timings: super::V2ReusableValidationTimings,
}

impl ObjectValidationSnapshot {
    pub(super) fn reusable(&self, source_sri: &str) -> Option<lpm_store::v2::ReusableObject> {
        self.results
            .get(source_sri)
            .and_then(|validation| validation.reusable.clone())
    }

    fn without_performed_work(mut self) -> Self {
        self.performed_count = 0;
        self.performed_hit_count = 0;
        self.concurrency = 0;
        self.timings = super::V2ReusableValidationTimings::default();
        self
    }
}

#[derive(Clone)]
pub(super) struct LinkMaterialization {
    pub(super) materialized: lpm_linker::MaterializedPackage,
    pub(super) freshly_populated: bool,
    pub(super) materialized_import_method: lpm_common::PackageImportMethod,
    pub(super) copy_verified: bool,
    pub(super) full_detach_verified: bool,
    pub(super) ms: u128,
    pub(super) timings: lpm_store::v2::LinkEntryTimings,
    pub(super) waits: super::timing::LinkTaskWaits,
}

/// Compute `(materialized_import_method, copy_verified, full_detach_verified)`
/// after `link_v2_one_with_timings` completes.
///
/// Preserves `plan.package_import_method` so steady-state warm `Copy + Copy`
/// and `Clone + Clone` workspaces stay on the O(1) fast path without rewriting
/// files, while keeping `copy_verified` / `full_detach_verified` false on
/// unverified O(1) warm reuses so tightened or `force_full_detach` waiters
/// still upgrade/detach in place once.
pub(super) fn effective_materialized_import_method(
    plan: &lpm_linker::v2::LinkPlanV2,
    target: &lpm_linker::v2::V2Target,
    freshly_populated: bool,
) -> (lpm_common::PackageImportMethod, bool, bool) {
    let is_cas = target.target.materialization == lpm_linker::Materialization::CasBacked;
    if freshly_populated || !is_cas {
        return (
            plan.package_import_method,
            !is_cas || !plan.package_import_method.allows_reflink(),
            !is_cas || !plan.package_import_method.allows_hardlinks(),
        );
    }
    if plan.import_method_tightened && !plan.package_import_method.allows_reflink() {
        return (plan.package_import_method, true, true);
    }
    if plan.requires_reuse_detach(target) && plan.requires_full_reuse_detach_walk(target) {
        return (plan.package_import_method, false, true);
    }
    (plan.package_import_method, false, false)
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct StorePolicyKey {
    store_root: std::path::PathBuf,
    uses_file_cas: bool,
    is_source_policy: bool,
    security_enabled: bool,
}

impl StorePolicyKey {
    fn from_store(store: &lpm_store::v2::Store) -> Self {
        Self {
            store_root: store.paths().root().to_path_buf(),
            uses_file_cas: store.uses_file_cas(),
            is_source_policy: store.object_integrity_policy()
                == lpm_store::v2::ObjectIntegrityPolicy::Source,
            security_enabled: store.security_analysis_policy().is_enabled(),
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct LinkMaterializationKey {
    virtual_store_root: std::path::PathBuf,
    store_policy: StorePolicyKey,
    graph_key: Arc<lpm_store::v2::GraphKey>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct LocalSourcePopulationKey {
    source_dir: std::path::PathBuf,
    source_sri: String,
}

struct RetainedOperation<T> {
    result: StdMutex<Option<Result<T, SharedMaterializationError>>>,
    ready: Notify,
    upgrade_lock: StdMutex<()>,
}

impl<T> Default for RetainedOperation<T> {
    fn default() -> Self {
        Self {
            result: StdMutex::new(None),
            ready: Notify::new(),
            upgrade_lock: StdMutex::new(()),
        }
    }
}

impl<T: Clone> RetainedOperation<T> {
    fn complete(&self, result: Result<T, SharedMaterializationError>) {
        *self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        self.ready.notify_waiters();
    }

    async fn wait(&self) -> Result<T, SharedMaterializationError> {
        loop {
            if let Some(result) = self
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return result;
            }
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
            {
                continue;
            }
            notified.await;
        }
    }
}

struct UnionObjectValidationOperation {
    result: RetainedOperation<ObjectValidationSnapshot>,
    telemetry_claimed: AtomicBool,
}

impl Default for UnionObjectValidationOperation {
    fn default() -> Self {
        Self {
            result: RetainedOperation::default(),
            telemetry_claimed: AtomicBool::new(false),
        }
    }
}

pub(super) struct InlineLinkClaim {
    operation: Option<Arc<RetainedOperation<LinkMaterialization>>>,
}

impl InlineLinkClaim {
    pub(super) fn complete(mut self, result: Result<LinkMaterialization, LpmError>) {
        if let Some(op) = self.operation.take() {
            op.complete(result.map_err(SharedMaterializationError::from));
        }
    }

    /// Complete the shared operation with `err` while returning an equivalent
    /// [`LpmError`] whose variant is preserved for the owning caller.
    pub(super) fn complete_err(mut self, err: LpmError) -> LpmError {
        let shared = SharedMaterializationError::from(err);
        if let Some(op) = self.operation.take() {
            op.complete(Err(shared.clone()));
        }
        LpmError::from(shared)
    }
}

impl Drop for InlineLinkClaim {
    fn drop(&mut self) {
        if let Some(op) = self.operation.take() {
            op.complete(Err(SharedMaterializationError::from(LpmError::Internal(
                "inline workspace link cancelled before completion".to_string(),
            ))));
        }
    }
}

impl RetainedOperation<LinkMaterialization> {
    #[cfg(test)]
    fn current_import_method(&self) -> Option<lpm_common::PackageImportMethod> {
        let guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(Ok(mat)) => Some(mat.materialized_import_method),
            _ => None,
        }
    }

    fn current_materialization_state(
        &self,
    ) -> Option<(lpm_common::PackageImportMethod, bool, bool)> {
        let guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(Ok(mat)) => Some((
                mat.materialized_import_method,
                mat.copy_verified,
                mat.full_detach_verified,
            )),
            _ => None,
        }
    }

    /// Upgrade an already-materialized package directory in place when a
    /// waiting workspace member requires a stricter import method (e.g. `Copy`
    /// after `Auto`/`Clone`, a tightened `Copy` waiter after an unverified O(1)
    /// warm reuse, or hardlink detachment after `Auto` or an unverified warm
    /// reuse), serializing across concurrent waiters so the in-place upgrade
    /// runs at most once per single-flight operation and upgrades the recorded
    /// method and verification flags.
    #[allow(clippy::too_many_arguments)]
    fn ensure_upgraded_in_place(
        &self,
        pkg_dir: &std::path::Path,
        waiter_method: lpm_common::PackageImportMethod,
        waiter_tightened: bool,
        is_cas_backed: bool,
        project_scope_detach: bool,
        force_full_detach: bool,
        links_cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<bool, LpmError> {
        let needs_copy = |current: lpm_common::PackageImportMethod, copy_verified: bool| {
            is_cas_backed
                && !waiter_method.allows_reflink()
                && (lpm_common::PackageImportMethod::tightens_materialization(
                    current,
                    waiter_method,
                ) || (waiter_tightened && !copy_verified))
        };
        let needs_detach = |current: lpm_common::PackageImportMethod,
                            full_detach_verified: bool| {
            let waiter_requires_detach =
                project_scope_detach || (is_cas_backed && !waiter_method.allows_hardlinks());
            waiter_requires_detach
                && (current.allows_hardlinks() || (force_full_detach && !full_detach_verified))
        };

        let Some((initial, initial_copy_verified, initial_detach_verified)) =
            self.current_materialization_state()
        else {
            return Ok(false);
        };
        if !needs_copy(initial, initial_copy_verified)
            && !needs_detach(initial, initial_detach_verified)
        {
            return Ok(false);
        }

        let _upgrade_guard = self
            .upgrade_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((current, current_copy_verified, current_detach_verified)) =
            self.current_materialization_state()
        else {
            return Ok(false);
        };
        let do_copy = needs_copy(current, current_copy_verified);
        let do_detach = !do_copy && needs_detach(current, current_detach_verified);
        if !do_copy && !do_detach {
            return Ok(false);
        }
        if links_cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(LpmError::Internal("workspace link cancelled".to_string()));
        }
        let (upgraded_method, upgraded_copy_verified) = if do_copy {
            lpm_linker::upgrade_package_to_independent_copies(pkg_dir)?;
            (lpm_common::PackageImportMethod::Copy, true)
        } else {
            lpm_linker::detach_package_hardlinks(pkg_dir)?;
            (lpm_common::PackageImportMethod::Clone, false)
        };
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(Ok(mat)) = guard.as_mut() {
            mat.materialized_import_method =
                mat.materialized_import_method.stricter(upgraded_method);
            mat.copy_verified |= upgraded_copy_verified;
            mat.full_detach_verified = true;
        }
        Ok(true)
    }
}

pub(super) struct WorkspaceLinkHandle {
    operation: Arc<RetainedOperation<LinkMaterialization>>,
    performed: bool,
    target_instance_id: lpm_common::PackageInstanceId,
    /// Set when a workspace member waiting on another member's single-flight
    /// materialization requires independent writable copies (e.g. member B set
    /// `lpm.unsharedPackages`, `--policy=allow`, or `package-import-method =
    /// clone|copy` while member A materialized under a looser method).
    detach_if_reused: bool,
    waiter_tightened: bool,
    force_full_detach: bool,
    project_scope_detach: bool,
    is_cas_backed: bool,
    waiter_import_method: lpm_common::PackageImportMethod,
    links_cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl WorkspaceLinkHandle {
    pub(super) fn performed(&self) -> bool {
        self.performed
    }

    pub(super) async fn wait(self) -> Result<Coordinated<LinkMaterialization>, LpmError> {
        let target_instance_id = self.target_instance_id;
        let mut coordinated = self
            .operation
            .wait()
            .await
            .map(|mut value| {
                value.materialized.instance_id = Some(target_instance_id);
                Coordinated {
                    value,
                    performed: self.performed,
                }
            })
            .map_err(LpmError::from)?;
        if self.detach_if_reused {
            // Run in-place upgrade/detach inline via `block_in_place` (on
            // multi-thread runtimes) instead of an untracked `spawn_blocking`,
            // matching `link_v2_finalize`, so `in_flight.abort_all()` /
            // workspace rollback can never race a background thread mutating
            // `.lpm/`. Synchronized on `self.operation` so multiple `copy`
            // waiters perform the in-place upgrade at most once.
            let pkg_dir = &coordinated.value.materialized.destination;
            let run_upgrade = || {
                self.operation.ensure_upgraded_in_place(
                    pkg_dir,
                    self.waiter_import_method,
                    self.waiter_tightened,
                    self.is_cas_backed,
                    self.project_scope_detach,
                    self.force_full_detach,
                    &self.links_cancelled,
                )
            };
            match tokio::runtime::Handle::try_current() {
                Ok(handle)
                    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
                {
                    let _ = tokio::task::block_in_place(run_upgrade)?;
                }
                _ => {
                    let _ = run_upgrade()?;
                }
            }
            if let Some((updated_method, updated_copy_verified, updated_detach_verified)) =
                self.operation.current_materialization_state()
            {
                coordinated.value.materialized_import_method = updated_method;
                coordinated.value.copy_verified = updated_copy_verified;
                coordinated.value.full_detach_verified = updated_detach_verified;
            }
        }
        Ok(coordinated)
    }
}

#[derive(Clone)]
struct CachedBlockedSetVersion {
    version_meta: Option<lpm_registry::types::BlockedSetVersionMeta>,
    time: Option<String>,
}

#[derive(Clone)]
enum BlockedSetCacheOutcome {
    Loaded(Option<CachedBlockedSetVersion>),
    Cancelled,
}

type BlockedSetVersionKey = (String, bool, String);
type SharedBlockedSetMeta = Option<Arc<lpm_registry::types::BlockedSetPackageMeta>>;
type BlockedSetCacheMap =
    StdMutex<HashMap<BlockedSetVersionKey, Arc<RetainedOperation<BlockedSetCacheOutcome>>>>;

type SharedV2StoreKey = (
    std::path::PathBuf,
    lpm_store::StoreVersion,
    bool,
    bool,
    lpm_common::PackageImportMethod,
);

type PolicyObjectValidationMap = Arc<dashmap::DashMap<String, ObjectValidation>>;

struct SharedLinkWorkItem {
    plan: Arc<lpm_linker::v2::LinkPlanV2>,
    target: Arc<lpm_linker::v2::V2Target>,
    store: Arc<lpm_store::v2::Store>,
    operation: Arc<RetainedOperation<LinkMaterialization>>,
    dispatched_at: std::time::Instant,
    unpacked_size: u64,
    seq: u64,
}

impl PartialEq for SharedLinkWorkItem {
    fn eq(&self, other: &Self) -> bool {
        self.unpacked_size == other.unpacked_size && self.seq == other.seq
    }
}

impl Eq for SharedLinkWorkItem {}

impl PartialOrd for SharedLinkWorkItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SharedLinkWorkItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Max-heap by `unpacked_size` (Longest Processing Time first so large
        // packages like `next` start at t=0 instead of waiting behind hundreds
        // of small packages), breaking ties FIFO by lowest `seq`.
        self.unpacked_size
            .cmp(&other.unpacked_size)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Default)]
struct SharedLinkPoolState {
    queue: std::collections::BinaryHeap<SharedLinkWorkItem>,
    next_seq: u64,
    active_workers: usize,
}

type SharedStoreIndexPending = Arc<lpm_store::v2::PendingStoreIndex>;

/// Canonicalize `path` if it exists, or canonicalize its nearest existing
/// ancestor and re-append the non-existent tail. This prevents symlinked
/// prefixes (such as `/var` vs `/private/var` on macOS) from splitting keys
/// before and after a virtual store directory is created.
fn canonicalize_store_root_key(path: &std::path::Path) -> std::path::PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cursor = path;
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = std::fs::canonicalize(parent) {
            for component in tail.into_iter().rev() {
                canon.push(component);
            }
            return canon;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct DeferredSharedOptionalPrune {
    pub nm_dir: std::path::PathBuf,
    pub slot: String,
    pub provider_store_key: Option<String>,
}

pub struct WorkspaceMaterializationCoordinator {
    unshared_local_source_roots: Box<[std::path::PathBuf]>,
    shared_v2_stores: StdMutex<HashMap<SharedV2StoreKey, Arc<lpm_store::v2::Store>>>,
    fetch_coordinator: Arc<super::FetchCoordinator>,
    fetch_semaphore: Arc<Semaphore>,
    download_concurrency: usize,
    fetch_extract_limiter: super::FetchExtractLimiter,
    v2_streaming_lane: Arc<super::V2StreamingLane>,
    limit_v1_extraction: bool,
    v2_link_task_semaphore: Arc<Semaphore>,
    link_finalize_semaphore: Arc<Semaphore>,
    shared_link_pool: Arc<StdMutex<SharedLinkPoolState>>,
    graph_key_cache: lpm_linker::v2::GraphKeyCache,
    object_validation_permits: Arc<Semaphore>,
    object_validation_results: StdMutex<HashMap<StorePolicyKey, PolicyObjectValidationMap>>,
    object_validations_in_flight: Mutex<HashSet<(StorePolicyKey, String)>>,
    object_validations_ready: Notify,
    object_validation_batch:
        StdMutex<HashMap<StorePolicyKey, lpm_store::v2::ReusableObjectValidationBatch>>,
    union_object_candidates: OnceLock<Arc<HashSet<String>>>,
    union_object_validation: StdMutex<HashMap<StorePolicyKey, Arc<UnionObjectValidationOperation>>>,
    local_source_populations: SingleFlight<
        LocalSourcePopulationKey,
        lpm_store::v2::LocalSourcePopulation,
        SharedMaterializationError,
    >,
    link_materializations:
        StdMutex<HashMap<LinkMaterializationKey, Arc<RetainedOperation<LinkMaterialization>>>>,
    links_cancelled: Arc<std::sync::atomic::AtomicBool>,
    allow_defer_hidden_fallback: std::sync::atomic::AtomicBool,
    dependency_script_ran: std::sync::atomic::AtomicBool,
    had_deferred_shared_optional_prunes: std::sync::atomic::AtomicBool,
    deferred_shared_optional_prunes: StdMutex<HashSet<DeferredSharedOptionalPrune>>,
    shared_virtual_stores_created_fresh: StdMutex<HashSet<std::path::PathBuf>>,
    shared_store_index_entries: StdMutex<HashMap<std::path::PathBuf, SharedStoreIndexPending>>,
    shared_fallback_entries: dashmap::DashMap<String, lpm_linker::v2::SharedFallbackEntryMeta>,
    workspace_root: OnceLock<std::path::PathBuf>,
    optional_peer_index:
        OnceLock<Arc<super::optional_peer_unification::WorkspaceOptionalPeerIndex>>,
    script_hash_cache: dashmap::DashMap<
        std::path::PathBuf,
        Result<Option<lpm_security::script_hash::ScriptHashWithPhaseBodies>, String>,
    >,
    blocked_set_meta_cache: BlockedSetCacheMap,
}

impl Default for WorkspaceMaterializationCoordinator {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl WorkspaceMaterializationCoordinator {
    pub(super) fn new(unshared_local_source_roots: Vec<std::path::PathBuf>) -> Self {
        let limit_v1_extraction = super::configured_fetch_extract_permits_from_env(false).is_some();
        let fetch_extract_limiter = super::configured_fetch_extract_permits_from_env(true)
            .map(super::fetch_extract_limiter_with_permits);
        let download_concurrency = super::max_concurrent_downloads();
        Self {
            unshared_local_source_roots: unshared_local_source_roots.into_boxed_slice(),
            shared_v2_stores: StdMutex::new(HashMap::new()),
            fetch_coordinator: super::FetchCoordinator::new_install_session(),
            fetch_semaphore: Arc::new(Semaphore::new(download_concurrency)),
            download_concurrency,
            fetch_extract_limiter,
            v2_streaming_lane: Arc::new(super::V2StreamingLane::default()),
            limit_v1_extraction,
            v2_link_task_semaphore: Arc::new(Semaphore::new(super::v2_link_task_concurrency(
                Semaphore::MAX_PERMITS,
            ))),
            #[cfg(target_os = "macos")]
            link_finalize_semaphore: Arc::new(Semaphore::new(2)),
            #[cfg(not(target_os = "macos"))]
            link_finalize_semaphore: Arc::new(Semaphore::new(
                lpm_common::resources::effective_cpu_count().clamp(2, 4),
            )),
            shared_link_pool: Arc::new(StdMutex::new(SharedLinkPoolState::default())),
            graph_key_cache: lpm_linker::v2::GraphKeyCache::default(),
            object_validation_permits: Arc::new(Semaphore::new(
                super::concurrency::v2_cache_check_concurrency(
                    super::concurrency::V2_CACHE_CHECK_MAX_CONCURRENCY,
                ),
            )),
            object_validation_results: StdMutex::new(HashMap::new()),
            object_validations_in_flight: Mutex::new(HashSet::new()),
            object_validations_ready: Notify::new(),
            object_validation_batch: StdMutex::new(HashMap::new()),
            union_object_candidates: OnceLock::new(),
            union_object_validation: StdMutex::new(HashMap::new()),
            local_source_populations: SingleFlight::default(),
            link_materializations: StdMutex::new(HashMap::new()),
            links_cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            allow_defer_hidden_fallback: std::sync::atomic::AtomicBool::new(false),
            dependency_script_ran: std::sync::atomic::AtomicBool::new(false),
            had_deferred_shared_optional_prunes: std::sync::atomic::AtomicBool::new(false),
            deferred_shared_optional_prunes: StdMutex::new(HashSet::new()),
            shared_virtual_stores_created_fresh: StdMutex::new(HashSet::new()),
            shared_store_index_entries: StdMutex::new(HashMap::new()),
            shared_fallback_entries: dashmap::DashMap::new(),
            workspace_root: OnceLock::new(),
            optional_peer_index: OnceLock::new(),
            script_hash_cache: dashmap::DashMap::new(),
            blocked_set_meta_cache: StdMutex::new(HashMap::new()),
        }
    }

    pub(super) fn link_finalize_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.link_finalize_semaphore)
    }

    pub(super) fn set_allow_defer_hidden_fallback(&self, allow: bool) {
        self.allow_defer_hidden_fallback
            .store(allow, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn allow_defer_hidden_fallback(&self) -> bool {
        self.allow_defer_hidden_fallback
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn note_dependency_script_ran(&self) {
        self.dependency_script_ran
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn any_dependency_script_ran(&self) -> bool {
        self.dependency_script_ran
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn note_deferred_shared_optional_prune(&self) {
        self.had_deferred_shared_optional_prunes
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn record_deferred_shared_optional_prune(
        &self,
        nm_dir: std::path::PathBuf,
        slot: String,
        provider_store_key: Option<String>,
    ) {
        self.note_deferred_shared_optional_prune();
        let mut guard = self
            .deferred_shared_optional_prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(DeferredSharedOptionalPrune {
            nm_dir,
            slot,
            provider_store_key,
        });
    }

    pub(super) fn had_deferred_shared_optional_prunes(&self) -> bool {
        self.had_deferred_shared_optional_prunes
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn take_deferred_shared_optional_prunes(&self) -> Vec<DeferredSharedOptionalPrune> {
        let mut guard = self
            .deferred_shared_optional_prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut entries: Vec<DeferredSharedOptionalPrune> = guard.drain().collect();
        entries.sort_unstable();
        entries
    }

    /// Applies deferred shared-store optional dependency link removals after
    /// workspace validation and lockfile commit succeed. A consumer's link to a
    /// provider store key is removed only when no surviving importer in the
    /// workspace still owns that provider store key.
    pub(super) fn apply_deferred_shared_optional_prunes(
        &self,
        workspace_root: &std::path::Path,
        importer_dirs: &[std::path::PathBuf],
        shared_scan: Option<&lpm_linker::v2::SharedWorkspaceScan>,
    ) -> Result<(), lpm_common::LpmError> {
        let prunes = self.take_deferred_shared_optional_prunes();
        if prunes.is_empty() {
            return Ok(());
        }
        let owned_scan;
        let scan = match shared_scan {
            Some(scan) => scan,
            None => {
                owned_scan =
                    lpm_linker::v2::scan_shared_workspace_ownership(workspace_root, importer_dirs);
                &owned_scan
            }
        };
        for prune in prunes {
            let Some(provider_key) = prune.provider_store_key.as_deref() else {
                continue;
            };
            if !scan.key_is_unreferenced(provider_key) {
                continue;
            }
            super::linking::remove_scoped_node_modules_entry(&prune.nm_dir, &prune.slot)?;
        }
        Ok(())
    }

    pub(super) fn set_workspace_root(&self, root: std::path::PathBuf) {
        let _ = self.workspace_root.set(root);
    }

    pub(crate) fn workspace_root(&self) -> Option<&std::path::Path> {
        self.workspace_root.get().map(std::path::PathBuf::as_path)
    }

    pub(super) fn publish_optional_peer_index(
        &self,
        index: super::optional_peer_unification::WorkspaceOptionalPeerIndex,
    ) {
        let _ = self.optional_peer_index.set(Arc::new(index));
    }

    pub(super) fn optional_peer_index(
        &self,
    ) -> Option<Arc<super::optional_peer_unification::WorkspaceOptionalPeerIndex>> {
        self.optional_peer_index.get().map(Arc::clone)
    }

    pub(super) fn mark_shared_virtual_store_created_fresh(
        &self,
        virtual_store_root: &std::path::Path,
    ) {
        let key = virtual_store_root
            .canonicalize()
            .unwrap_or_else(|_| virtual_store_root.to_path_buf());
        self.shared_virtual_stores_created_fresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key);
    }

    pub(super) fn is_shared_virtual_store_created_fresh(
        &self,
        virtual_store_root: &std::path::Path,
    ) -> bool {
        let stores = self
            .shared_virtual_stores_created_fresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stores.is_empty() {
            return false;
        }
        if stores.contains(virtual_store_root) {
            return true;
        }
        virtual_store_root
            .canonicalize()
            .is_ok_and(|canon| stores.contains(&canon))
    }

    pub(super) fn record_shared_fallback_entry(
        &self,
        key_dir: &str,
        target: &lpm_linker::v2::V2Target,
    ) {
        if self.shared_fallback_entries.contains_key(key_dir) {
            return;
        }
        let no_optional_peers = target.target.patch_fingerprint.is_none()
            && target.target.materialization == lpm_linker::Materialization::CasBacked
            && (target
                .warm_object_hints
                .as_ref()
                .is_some_and(|hints| hints.no_optional_peers)
                || target
                    .fresh_object
                    .as_ref()
                    .is_some_and(|obj| obj.no_optional_peers()));
        let present_dep_locals = if no_optional_peers {
            Vec::new()
        } else {
            let mut locals: Vec<String> = target
                .dependency_targets
                .keys()
                .chain(target.peer_targets.keys())
                .cloned()
                .collect();
            locals.sort_unstable();
            locals.dedup();
            locals
        };
        self.shared_fallback_entries
            .entry(key_dir.to_owned())
            .or_insert_with(|| lpm_linker::v2::SharedFallbackEntryMeta {
                name: target.target.name.clone(),
                version: target.target.version.clone(),
                no_optional_peers,
                present_dep_locals,
            });
    }

    pub(super) fn take_shared_fallback_entries(
        &self,
    ) -> HashMap<String, lpm_linker::v2::SharedFallbackEntryMeta> {
        let mut out = HashMap::with_capacity(self.shared_fallback_entries.len());
        for entry in self.shared_fallback_entries.iter() {
            out.insert(entry.key().clone(), entry.value().clone());
        }
        out
    }

    fn validation_results_for(&self, policy: &StorePolicyKey) -> PolicyObjectValidationMap {
        let mut by_policy = self
            .object_validation_results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            by_policy
                .entry(policy.clone())
                .or_insert_with(|| Arc::new(dashmap::DashMap::new())),
        )
    }

    fn invalidate_validation_sri_all_policies(&self, source_sri: &str) {
        let by_policy = self
            .object_validation_results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for map in by_policy.values() {
            map.remove(source_sri);
        }
    }

    pub(super) async fn cached_blocked_set_meta<F, Fut>(
        &self,
        name: &str,
        is_lpm: bool,
        versions: &[&str],
        load: F,
    ) -> SharedBlockedSetMeta
    where
        F: FnOnce(Vec<String>) -> Fut,
        Fut: Future<Output = Option<lpm_registry::types::BlockedSetPackageMeta>>,
    {
        let mut requested: Vec<String> = Vec::with_capacity(versions.len());
        for &version in versions {
            if !requested.iter().any(|existing| existing == version) {
                requested.push(version.to_owned());
            }
        }
        if requested.is_empty() {
            return None;
        }
        let mut load = Some(load);
        let mut assembled = lpm_registry::types::BlockedSetPackageMeta {
            time: HashMap::with_capacity(requested.len()),
            versions: HashMap::with_capacity(requested.len()),
        };
        let mut pending_versions = requested;
        loop {
            let mut to_load: Vec<(String, Arc<RetainedOperation<BlockedSetCacheOutcome>>)> =
                Vec::new();
            let mut wait_ops: Vec<(String, Arc<RetainedOperation<BlockedSetCacheOutcome>>)> =
                Vec::with_capacity(pending_versions.len());
            {
                let mut cache = self
                    .blocked_set_meta_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for version in std::mem::take(&mut pending_versions) {
                    let key = (name.to_owned(), is_lpm, version.clone());
                    let (operation, performed) = match cache.entry(key) {
                        std::collections::hash_map::Entry::Occupied(entry) => {
                            (Arc::clone(entry.get()), false)
                        }
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            let operation = Arc::new(RetainedOperation::default());
                            entry.insert(Arc::clone(&operation));
                            (operation, true)
                        }
                    };
                    if performed {
                        to_load.push((version.clone(), Arc::clone(&operation)));
                    }
                    wait_ops.push((version, operation));
                }
            }
            if !to_load.is_empty() {
                // Cancellation-safe guard: if this task is aborted or panics
                // while `load(...)` is in flight, evict the cancelled entries
                // from `blocked_set_meta_cache` and wake sibling waiters with
                // `Cancelled` so they retry instead of caching `None`.
                struct CompleteOnDrop<'a> {
                    cache: &'a BlockedSetCacheMap,
                    name: String,
                    is_lpm: bool,
                    pending: Vec<(String, Arc<RetainedOperation<BlockedSetCacheOutcome>>)>,
                }
                impl Drop for CompleteOnDrop<'_> {
                    fn drop(&mut self) {
                        if self.pending.is_empty() {
                            return;
                        }
                        let mut cache = self
                            .cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for (version, operation) in self.pending.drain(..) {
                            let key = (self.name.clone(), self.is_lpm, version);
                            if cache
                                .get(&key)
                                .is_some_and(|existing| Arc::ptr_eq(existing, &operation))
                            {
                                cache.remove(&key);
                            }
                            operation.complete(Ok(BlockedSetCacheOutcome::Cancelled));
                        }
                    }
                }

                let missing_versions: Vec<String> =
                    to_load.iter().map(|(v, _)| v.clone()).collect();
                let mut guard = CompleteOnDrop {
                    cache: &self.blocked_set_meta_cache,
                    name: name.to_owned(),
                    is_lpm,
                    pending: to_load,
                };
                if let Some(loader) = load.take() {
                    let mut loaded = loader(missing_versions).await;
                    for (version, operation) in guard.pending.drain(..) {
                        let entry = loaded.as_mut().and_then(|meta| {
                            let version_meta = meta.versions.remove(&version);
                            let time = meta.time.remove(&version);
                            (version_meta.is_some() || time.is_some())
                                .then_some(CachedBlockedSetVersion { version_meta, time })
                        });
                        operation.complete(Ok(BlockedSetCacheOutcome::Loaded(entry)));
                    }
                } else {
                    // Already consumed `load` in an earlier iteration; drop
                    // guard cleanly evicts and cancels so another caller can
                    // load.
                    drop(guard);
                }
            }
            let mut cancelled_versions = Vec::new();
            for (version, operation) in wait_ops {
                match operation.wait().await {
                    Ok(BlockedSetCacheOutcome::Loaded(Some(entry))) => {
                        if let Some(version_meta) = entry.version_meta {
                            assembled.versions.insert(version.clone(), version_meta);
                        }
                        if let Some(time) = entry.time {
                            assembled.time.insert(version, time);
                        }
                    }
                    Ok(BlockedSetCacheOutcome::Loaded(None)) | Err(_) => {}
                    Ok(BlockedSetCacheOutcome::Cancelled) => {
                        cancelled_versions.push(version);
                    }
                }
            }
            if cancelled_versions.is_empty() || load.is_none() {
                break;
            }
            pending_versions = cancelled_versions;
        }
        (!assembled.versions.is_empty() || !assembled.time.is_empty()).then(|| Arc::new(assembled))
    }

    pub fn cached_script_hash_with_phase_bodies(
        &self,
        pkg_dir: &std::path::Path,
    ) -> Result<Option<lpm_security::script_hash::ScriptHashWithPhaseBodies>, LpmError> {
        if let Some(cached) = self.script_hash_cache.get(pkg_dir) {
            return cached.value().clone().map_err(LpmError::Store);
        }
        let computed =
            lpm_security::script_hash::try_compute_script_hash_with_phase_bodies(pkg_dir);
        let entry = match &computed {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(error.to_string()),
        };
        self.script_hash_cache.insert(pkg_dir.to_path_buf(), entry);
        computed
    }

    pub(super) fn fetch_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.fetch_semaphore)
    }

    /// How many downloads `fetch_semaphore` lets run at once.
    pub(super) fn download_concurrency(&self) -> usize {
        self.download_concurrency
    }

    pub(super) fn fetch_extract_limiter(
        &self,
        v2_store_active: bool,
    ) -> super::FetchExtractLimiter {
        if v2_store_active || self.limit_v1_extraction {
            self.fetch_extract_limiter.clone()
        } else {
            None
        }
    }

    pub(super) fn v2_streaming_lane(&self) -> Arc<super::V2StreamingLane> {
        Arc::clone(&self.v2_streaming_lane)
    }

    pub(super) fn v2_link_task_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.v2_link_task_semaphore)
    }

    pub(super) fn known_reusable_object_dir(
        &self,
        store: &lpm_store::v2::Store,
        source_sri: &str,
    ) -> Option<std::path::PathBuf> {
        let policy = StorePolicyKey::from_store(store);
        let results = self
            .object_validation_results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&policy)
            .map(Arc::clone)?;
        results
            .get(source_sri)
            .and_then(|entry| entry.reusable.as_ref().map(|obj| obj.path.clone()))
    }

    pub(super) fn graph_key_cache(&self) -> &lpm_linker::v2::GraphKeyCache {
        &self.graph_key_cache
    }

    pub(super) fn publish_union_object_candidates(
        &self,
        source_sris: impl IntoIterator<Item = String>,
    ) {
        let mut scratch = [0u8; 64];
        let source_sris: HashSet<String> = source_sris
            .into_iter()
            .filter(|sri| {
                lpm_common::integrity::Integrity::decode_into(sri, &mut scratch).is_some()
            })
            .collect();
        if !source_sris.is_empty() {
            let _ = self.union_object_candidates.set(Arc::new(source_sris));
        }
    }

    pub(super) fn start_union_object_validation(
        self: &Arc<Self>,
        store: Arc<lpm_store::v2::Store>,
    ) {
        let Some(source_sris) = self.union_object_candidates.get().map(Arc::clone) else {
            return;
        };
        let policy = StorePolicyKey::from_store(&store);
        let operation = {
            let mut map = self
                .union_object_validation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.contains_key(&policy) {
                return;
            }
            let operation = Arc::new(UnionObjectValidationOperation::default());
            map.insert(policy, Arc::clone(&operation));
            operation
        };
        let coordinator = Arc::clone(self);
        tokio::spawn(async move {
            let result = coordinator
                .validate_object_set(&source_sris, store)
                .await
                .map_err(SharedMaterializationError::from);
            operation.result.complete(result);
        });
    }

    pub(super) async fn populate_local_source(
        &self,
        source_dir: std::path::PathBuf,
        source_sri: String,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<Coordinated<lpm_store::v2::LocalSourcePopulation>, LpmError> {
        if self
            .unshared_local_source_roots
            .iter()
            .any(|root| source_dir.starts_with(root))
        {
            let validation_sri = source_sri.clone();
            let object_dir = tokio::task::spawn_blocking(move || {
                store.populate_local_source_object(&source_dir, &source_sri)
            })
            .await
            .map_err(|error| {
                LpmError::Internal(format!("virtual-store local-source task panicked: {error}"))
            })??;
            self.invalidate_validation_sri_all_policies(&validation_sri);
            return Ok(Coordinated {
                value: object_dir,
                performed: true,
            });
        }

        let key = LocalSourcePopulationKey {
            source_dir,
            source_sri,
        };
        let validation_sri = key.source_sri.clone();
        let operation_key = key.clone();
        let result = self
            .local_source_populations
            .run(key, || async move {
                tokio::task::spawn_blocking(move || {
                    store.populate_local_source_object(
                        &operation_key.source_dir,
                        &operation_key.source_sri,
                    )
                })
                .await
                .map_err(|error| {
                    SharedMaterializationError::from(LpmError::Internal(format!(
                        "virtual-store local-source task panicked: {error}"
                    )))
                })?
                .map_err(SharedMaterializationError::from)
            })
            .await
            .map_err(LpmError::from);
        if result.is_ok() {
            self.invalidate_validation_sri_all_policies(&validation_sri);
        }
        result
    }

    pub(super) fn shared_v2_store_with_import_method(
        &self,
        lpm_root: &lpm_common::LpmRoot,
        store_version: lpm_store::StoreVersion,
        object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
        security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
        package_import_method: lpm_common::PackageImportMethod,
    ) -> Arc<lpm_store::v2::Store> {
        let key = (
            lpm_root.root().to_path_buf(),
            store_version,
            object_integrity_policy == lpm_store::v2::ObjectIntegrityPolicy::Source,
            security_analysis_policy.is_enabled(),
            package_import_method,
        );
        let mut stores = self
            .shared_v2_stores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(stores.entry(key).or_insert_with(|| {
            Arc::new(
                lpm_store::v2::Store::from_lpm_root_for_version_with_policies(
                    lpm_root,
                    store_version,
                    object_integrity_policy,
                    security_analysis_policy,
                )
                .with_package_import_method(package_import_method),
            )
        }))
    }

    /// Returns `true` iff `store` is one of this coordinator's shared v2
    /// stores whose `WarmLinkIndex` flush is deferred to
    /// [`Self::flush_shared_warm_link_indexes`].
    pub(super) fn owns_shared_v2_store(&self, store: &Arc<lpm_store::v2::Store>) -> bool {
        self.shared_v2_stores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|shared| Arc::ptr_eq(shared, store))
    }

    /// Return the shared pending `.store-index` map for `store_root` so all
    /// workspace members targeting that shared virtual store coalesce their
    /// `LinkMeta` entries into a single atomic `.store-index` flush.
    pub(crate) fn shared_store_index_for(
        &self,
        store_root: &std::path::Path,
    ) -> SharedStoreIndexPending {
        let canonical_root = canonicalize_store_root_key(store_root);
        let mut guard = self
            .shared_store_index_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(canonical_root)
                .or_insert_with(|| Arc::new(lpm_store::v2::PendingStoreIndex::new())),
        )
    }

    /// Flush every shared project-local virtual store's `.store-index` once at
    /// the end of a workspace install.
    pub(super) fn flush_shared_project_store_indexes(&self) -> Result<(), LpmError> {
        let roots: Vec<(std::path::PathBuf, SharedStoreIndexPending)> = self
            .shared_store_index_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(root, map)| (root.clone(), Arc::clone(map)))
            .collect();
        let mut first_err: Option<LpmError> = None;
        for (store_root, pending) in roots {
            if let Err(err) = pending.flush_to(&store_root)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Flush every shared v2 store's `WarmLinkIndex` once at the end of a
    /// recursive workspace install instead of once per member.
    pub(super) fn flush_shared_warm_link_indexes(&self) {
        let stores: Vec<Arc<lpm_store::v2::Store>> = self
            .shared_v2_stores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for store in stores {
            store.flush_warm_link_index();
        }
    }

    pub(super) fn record_fresh_object(
        &self,
        store: &lpm_store::v2::Store,
        source_sri: String,
        mut reusable: lpm_store::v2::ReusableObject,
    ) {
        if !store
            .paths()
            .object_dir(&source_sri)
            .is_ok_and(|expected| expected == reusable.path)
        {
            // Redirected away from canonical `objects/<sri>` (e.g. adopted
            // link dir): never carry `published_record_identity` or
            // `readonly_files` shortcuts onto a non-object path (`DECISIONS.md` #10).
            reusable.published_record_identity = None;
            reusable.readonly_files = false;
        }
        let policy = StorePolicyKey::from_store(store);
        self.validation_results_for(&policy).insert(
            source_sri,
            ObjectValidation {
                reusable: Some(reusable),
                timings: lpm_store::v2::ReusableObjectCheckTimings::default(),
            },
        );
    }

    #[allow(dead_code)]
    pub(super) async fn validate_objects(
        &self,
        source_sris: &[&str],
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<ObjectValidationSnapshot, LpmError> {
        self.validate_objects_with_fresh(source_sris, store, None)
            .await
    }

    pub(super) async fn validate_objects_with_fresh(
        &self,
        source_sris: &[&str],
        store: Arc<lpm_store::v2::Store>,
        fetch_coord: Option<&super::FetchCoordinator>,
    ) -> Result<ObjectValidationSnapshot, LpmError> {
        let policy = StorePolicyKey::from_store(&store);
        let results = self.validation_results_for(&policy);
        if let Some(coord) = fetch_coord {
            for source_sri in source_sris {
                let already_hit = results
                    .get(*source_sri)
                    .is_some_and(|v| v.reusable.is_some());
                if !already_hit
                    && let Some(reusable) = coord.get_fresh_v2_object(&store, source_sri)
                {
                    self.record_fresh_object(&store, (*source_sri).to_string(), reusable);
                }
            }
        }
        let union_op = self
            .union_object_validation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&policy)
            .map(Arc::clone);
        if let (Some(candidates), Some(operation)) = (self.union_object_candidates.get(), union_op)
            && source_sris
                .iter()
                .all(|source_sri| candidates.contains(*source_sri))
        {
            let snapshot = operation.result.wait().await.map_err(LpmError::from)?;
            if operation.telemetry_claimed.swap(true, Ordering::AcqRel) {
                return Ok(snapshot.without_performed_work());
            }
            return Ok(snapshot);
        }

        let requested: HashSet<String> = source_sris
            .iter()
            .map(|source_sri| (*source_sri).to_string())
            .collect();
        self.validate_object_set(&requested, store).await
    }

    async fn validate_object_set(
        &self,
        requested: &HashSet<String>,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<ObjectValidationSnapshot, LpmError> {
        let policy = StorePolicyKey::from_store(&store);
        let results = self.validation_results_for(&policy);
        let mut performed_count = 0usize;
        let mut performed_hit_count = 0usize;
        let mut max_concurrency = 0usize;
        let mut timings = super::V2ReusableValidationTimings::default();
        let validation_batch = {
            let mut batches = self
                .object_validation_batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            batches
                .entry(policy.clone())
                .or_insert_with(|| store.reusable_object_validation_batch())
                .for_expected_lookups(requested.len())
        };

        loop {
            let notified = self.object_validations_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut in_flight = self.object_validations_in_flight.lock().await;
            let mut claimed = Vec::new();
            let mut waiting = false;
            for source_sri in requested {
                if results.contains_key(source_sri) {
                    continue;
                }
                let flight_key = (policy.clone(), source_sri.clone());
                if in_flight.contains(&flight_key) {
                    waiting = true;
                } else {
                    in_flight.insert(flight_key);
                    claimed.push(source_sri.clone());
                }
            }
            drop(in_flight);

            if !claimed.is_empty() {
                let mut completed = Vec::with_capacity(claimed.len());
                // Mirror standalone prevalidation: warm V2 Source checks are a fast
                // stat + sidecar read, so avoid fanning out up to 16 blocking threads
                // unless a slow check spills onto the parallel lane.
                let inline_source_check = store.object_integrity_policy()
                    == lpm_store::v2::ObjectIntegrityPolicy::Source
                    && store.supports_streamed_object_ingest()
                    && claimed.len() <= 256;
                let remaining = if inline_source_check {
                    const INLINE_SLOW_CHECK_THRESHOLD_MS: u128 = 10;
                    max_concurrency = max_concurrency.max(1);
                    let permit = self.object_validation_permits.acquire().await.map_err(|_| {
                        LpmError::Internal(
                            "virtual-store object validation semaphore closed".into(),
                        )
                    });
                    let inline_result = match permit {
                        Ok(_permit) => {
                            let check_source_sris = claimed.clone();
                            let store = Arc::clone(&store);
                            let validation_batch = validation_batch.clone();
                            tokio::task::spawn_blocking(move || {
                                let inline_started = std::time::Instant::now();
                                let mut batch_results = Vec::with_capacity(check_source_sris.len());
                                let mut iter = check_source_sris.into_iter();
                                while let Some(source_sri) = iter.next() {
                                    let (reusable, timings) = store
                                        .reusable_object_with_timings_in_batch(
                                            &source_sri,
                                            &validation_batch,
                                        )?;
                                    let slow = inline_started.elapsed().as_millis()
                                        >= INLINE_SLOW_CHECK_THRESHOLD_MS;
                                    batch_results
                                        .push((source_sri, ObjectValidation { reusable, timings }));
                                    if slow {
                                        let overflow: Vec<String> = iter.collect();
                                        return Ok::<_, LpmError>((batch_results, overflow));
                                    }
                                }
                                Ok::<_, LpmError>((batch_results, Vec::new()))
                            })
                            .await
                            .map_err(|error| {
                                LpmError::Internal(format!(
                                    "virtual-store cache check task panicked: {error}"
                                ))
                            })
                            .and_then(|res| res)
                        }
                        Err(error) => Err(error),
                    };
                    match inline_result {
                        Ok((batch_results, overflow)) => {
                            completed.extend(batch_results);
                            overflow
                        }
                        Err(error) => {
                            let mut in_flight = self.object_validations_in_flight.lock().await;
                            for source_sri in &claimed {
                                in_flight.remove(&(policy.clone(), source_sri.clone()));
                            }
                            drop(in_flight);
                            self.object_validations_ready.notify_waiters();
                            return Err(error);
                        }
                    }
                } else {
                    claimed.clone()
                };

                if !remaining.is_empty() {
                    let concurrency = self.object_validation_concurrency(remaining.len());
                    max_concurrency = max_concurrency.max(concurrency);
                    let worker_count = concurrency.min(remaining.len());
                    let work_queue = Arc::new(StdMutex::new(remaining.into_iter()));
                    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let permits = Arc::clone(&self.object_validation_permits);
                    let mut workers = Vec::with_capacity(worker_count);
                    for _ in 0..worker_count {
                        let work_queue = Arc::clone(&work_queue);
                        let cancel = Arc::clone(&cancel);
                        let permits = Arc::clone(&permits);
                        let store = Arc::clone(&store);
                        let validation_batch = validation_batch.clone();
                        workers.push(async move {
                            let _permit = permits.acquire_owned().await.map_err(|_| {
                                LpmError::Internal(
                                    "virtual-store object validation semaphore closed".into(),
                                )
                            })?;
                            tokio::task::spawn_blocking(move || {
                                let mut local = Vec::new();
                                loop {
                                    if cancel.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    let next = work_queue
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .next();
                                    let Some(source_sri) = next else {
                                        break;
                                    };
                                    match store.reusable_object_with_timings_in_batch(
                                        &source_sri,
                                        &validation_batch,
                                    ) {
                                        Ok((reusable, timings)) => {
                                            local.push((
                                                source_sri,
                                                ObjectValidation { reusable, timings },
                                            ));
                                        }
                                        Err(error) => {
                                            cancel.store(true, Ordering::Relaxed);
                                            return Err(error);
                                        }
                                    }
                                }
                                Ok::<_, LpmError>(local)
                            })
                            .await
                            .map_err(|error| {
                                LpmError::Internal(format!(
                                    "virtual-store cache check task panicked: {error}"
                                ))
                            })?
                        });
                    }
                    let worker_results = futures::future::join_all(workers).await;
                    for result in worker_results {
                        match result {
                            Ok(batch) => completed.extend(batch),
                            Err(error) => {
                                let mut in_flight = self.object_validations_in_flight.lock().await;
                                for source_sri in &claimed {
                                    in_flight.remove(&(policy.clone(), source_sri.clone()));
                                }
                                drop(in_flight);
                                self.object_validations_ready.notify_waiters();
                                return Err(error);
                            }
                        }
                    }
                }

                performed_count = performed_count.saturating_add(completed.len());
                let mut in_flight = self.object_validations_in_flight.lock().await;
                for (source_sri, validation) in completed {
                    let hit = validation.reusable.is_some();
                    timings.record(validation.timings, hit);
                    performed_hit_count = performed_hit_count.saturating_add(usize::from(hit));
                    if hit
                        || results
                            .get(&source_sri)
                            .is_none_or(|existing| existing.reusable.is_none())
                    {
                        results.insert(source_sri.clone(), validation);
                    }
                    in_flight.remove(&(policy.clone(), source_sri));
                }
                drop(in_flight);
                self.object_validations_ready.notify_waiters();
                continue;
            }

            if waiting {
                notified.await;
                continue;
            }
            break;
        }

        Ok(ObjectValidationSnapshot {
            results,
            performed_count,
            performed_hit_count,
            concurrency: max_concurrency,
            timings,
        })
    }

    #[cfg(test)]
    async fn validate_object(
        &self,
        source_sri: String,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<Coordinated<ObjectValidation>, LpmError> {
        let policy = StorePolicyKey::from_store(&store);
        let snapshot = self.validate_objects(&[source_sri.as_str()], store).await?;
        let value = self
            .validation_results_for(&policy)
            .get(&source_sri)
            .map(|validation| validation.clone())
            .ok_or_else(|| {
                LpmError::Store(format!(
                    "virtual-store object validation completed without a result for {source_sri}"
                ))
            })?;
        Ok(Coordinated {
            value,
            performed: snapshot.performed_count != 0,
        })
    }

    pub(super) fn fetch_coordinator(&self) -> Arc<super::FetchCoordinator> {
        Arc::clone(&self.fetch_coordinator)
    }

    pub(super) fn object_validation_concurrency(&self, candidate_count: usize) -> usize {
        super::concurrency::v2_cache_check_concurrency(candidate_count)
    }

    #[cfg(test)]
    async fn materialize_link(
        &self,
        plan: Arc<lpm_linker::v2::LinkPlanV2>,
        target: Arc<lpm_linker::v2::V2Target>,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<Coordinated<LinkMaterialization>, LpmError> {
        self.dispatch_link(plan, target, store)?.wait().await
    }

    /// Cancel any queued workspace link tasks and wait for every already-running
    /// blocking link task to exit before workspace rollback removes `node_modules`.
    pub(super) async fn cancel_and_drain_links(&self) {
        self.links_cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        {
            let err = SharedMaterializationError::from(LpmError::Internal(
                "workspace link cancelled".to_string(),
            ));
            let mut pool = self
                .shared_link_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while let Some(item) = pool.queue.pop() {
                item.operation.complete(Err(err.clone()));
            }
        }
        let ops: Vec<Arc<RetainedOperation<LinkMaterialization>>> = {
            let materializations = self
                .link_materializations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            materializations.values().cloned().collect()
        };
        for op in ops {
            let _ = op.wait().await;
        }
    }

    /// Atomically claim single-flight ownership of `(virtual_store_root, store_policy, graph_key)`
    /// so a cold extraction task can run `link_v2_one_with_timings` inline on
    /// the hot blocking thread and publish the result to any sibling workspace
    /// members that later request the same graph key.
    pub(super) fn try_claim_inline_link(
        &self,
        plan: &lpm_linker::v2::LinkPlanV2,
        target: &lpm_linker::v2::V2Target,
        store: &lpm_store::v2::Store,
    ) -> Option<InlineLinkClaim> {
        let graph_key = plan.graph_key_for(target).ok()?;
        let key = LinkMaterializationKey {
            virtual_store_root: plan.virtual_store_root.clone(),
            store_policy: StorePolicyKey::from_store(store),
            graph_key: Arc::clone(&graph_key),
        };
        let mut materializations = self
            .link_materializations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Check cancellation *after* acquiring `link_materializations` so
        // `cancel_and_drain_links` (which sets `links_cancelled = true` before
        // locking `link_materializations`) either awaits any claimed inline
        // link or prevents new claims from starting concurrently with rollback.
        if self.links_cancelled.load(Ordering::Acquire) || materializations.contains_key(&key) {
            return None;
        }
        if plan.is_shared_workspace_store {
            self.record_shared_fallback_entry(graph_key.dir_name(), target);
        }
        let operation = Arc::new(RetainedOperation::default());
        materializations.insert(key, Arc::clone(&operation));
        Some(InlineLinkClaim {
            operation: Some(operation),
        })
    }

    pub(super) fn dispatch_link(
        &self,
        plan: Arc<lpm_linker::v2::LinkPlanV2>,
        target: Arc<lpm_linker::v2::V2Target>,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<WorkspaceLinkHandle, LpmError> {
        let target_instance_id = target.instance_id;
        let graph_key = plan.graph_key_for(&target)?;
        if plan.is_shared_workspace_store {
            self.record_shared_fallback_entry(graph_key.dir_name(), &target);
        }
        let key = LinkMaterializationKey {
            virtual_store_root: plan.virtual_store_root.clone(),
            store_policy: StorePolicyKey::from_store(&store),
            graph_key,
        };
        let (operation, performed) = {
            let mut materializations = self
                .link_materializations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match materializations.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    (Arc::clone(entry.get()), false)
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let operation = Arc::new(RetainedOperation::default());
                    entry.insert(Arc::clone(&operation));
                    (operation, true)
                }
            }
        };
        let detach_if_reused = !performed && plan.requires_reuse_detach(&target);
        let waiter_tightened = detach_if_reused && plan.import_method_tightened;
        let force_full_detach = detach_if_reused && plan.requires_full_reuse_detach_walk(&target);
        let project_scope_detach =
            detach_if_reused && plan.requires_project_scope_reuse_detach(&target);
        let is_cas_backed = target.target.materialization == lpm_linker::Materialization::CasBacked;
        let waiter_import_method = plan.package_import_method;
        if performed {
            let task_operation = Arc::clone(&operation);
            let semaphore = Arc::clone(&self.v2_link_task_semaphore);
            let links_cancelled = Arc::clone(&self.links_cancelled);
            let span = tracing::debug_span!(target: "lpm_install_timeline", "v2_link_task");
            let dispatched = std::time::Instant::now();
            tokio::spawn(async move {
                let result = async {
                    if links_cancelled.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(SharedMaterializationError::from(LpmError::Internal(
                            "workspace link cancelled".to_string(),
                        )));
                    }
                    tracing::event!(name: "admission_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                    let _permit = semaphore.acquire_owned().await.map_err(|_| {
                        SharedMaterializationError::from(LpmError::Internal(
                            "virtual-store link semaphore closed".to_string(),
                        ))
                    })?;
                    if links_cancelled.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(SharedMaterializationError::from(LpmError::Internal(
                            "workspace link cancelled".to_string(),
                        )));
                    }
                    let admitted = std::time::Instant::now();
                    tracing::event!(name: "admission_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                    let worker_span = tracing::Span::current();
                    tracing::event!(name: "enqueue", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                    let links_cancelled_blocking = Arc::clone(&links_cancelled);
                    tokio::task::spawn_blocking(move || {
                        if links_cancelled_blocking.load(std::sync::atomic::Ordering::Acquire) {
                            return Err(LpmError::Internal("workspace link cancelled".to_string()));
                        }
                        let _entered = worker_span.enter();
                        tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                        let work_start = std::time::Instant::now();
                        let waits = super::timing::LinkTaskWaits {
                            permit_ns: super::timing::nanos_between(dispatched, admitted),
                            blocking_queue_ns: super::timing::nanos_between(admitted, work_start),
                            batch_queue_ns: 0,
                        };
                        let result = lpm_linker::v2::link_v2_one_with_timings(&plan, &target, &store).map(
                            |(materialized, freshly_populated, timings)| {
                                let (
                                    materialized_import_method,
                                    copy_verified,
                                    full_detach_verified,
                                ) = effective_materialized_import_method(
                                    &plan,
                                    &target,
                                    freshly_populated,
                                );
                                LinkMaterialization {
                                    materialized,
                                    freshly_populated,
                                    materialized_import_method,
                                    copy_verified,
                                    full_detach_verified,
                                    ms: work_start.elapsed().as_millis(),
                                    timings,
                                    waits,
                                }
                            },
                        );
                        tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
                        result
                    })
                    .await
                    .map_err(|error| {
                        SharedMaterializationError::from(LpmError::Internal(format!(
                            "virtual-store link task panicked: {error}"
                        )))
                    })?
                    .map_err(SharedMaterializationError::from)
                }
                .await;
                task_operation.complete(result);
            }.instrument(span));
        }
        Ok(WorkspaceLinkHandle {
            operation,
            performed,
            target_instance_id,
            detach_if_reused,
            waiter_tightened,
            force_full_detach,
            project_scope_detach,
            is_cas_backed,
            waiter_import_method,
            links_cancelled: Arc::clone(&self.links_cancelled),
        })
    }

    pub(super) fn dispatch_links_batched(
        &self,
        plan: Arc<lpm_linker::v2::LinkPlanV2>,
        targets: Vec<(Option<std::num::NonZeroU64>, Arc<lpm_linker::v2::V2Target>)>,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<Vec<WorkspaceLinkHandle>, LpmError> {
        let mut prepared = Vec::with_capacity(targets.len());
        for (size, target) in targets {
            let graph_key = plan.graph_key_for(&target)?;
            if plan.is_shared_workspace_store {
                self.record_shared_fallback_entry(graph_key.dir_name(), &target);
            }
            prepared.push((size.map_or(0, std::num::NonZeroU64::get), target, graph_key));
        }

        let mut handles = Vec::with_capacity(prepared.len());
        let mut work_items = Vec::new();
        let store_policy = StorePolicyKey::from_store(&store);
        {
            let mut materializations = self
                .link_materializations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (unpacked_size, target, graph_key) in prepared {
                let target_instance_id = target.instance_id;
                let key = LinkMaterializationKey {
                    virtual_store_root: plan.virtual_store_root.clone(),
                    store_policy: store_policy.clone(),
                    graph_key,
                };
                let (operation, performed) = match materializations.entry(key) {
                    std::collections::hash_map::Entry::Occupied(entry) => {
                        (Arc::clone(entry.get()), false)
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let operation = Arc::new(RetainedOperation::default());
                        entry.insert(Arc::clone(&operation));
                        (operation, true)
                    }
                };
                let detach_if_reused = !performed && plan.requires_reuse_detach(&target);
                let waiter_tightened = detach_if_reused && plan.import_method_tightened;
                let force_full_detach =
                    detach_if_reused && plan.requires_full_reuse_detach_walk(&target);
                let project_scope_detach =
                    detach_if_reused && plan.requires_project_scope_reuse_detach(&target);
                let is_cas_backed =
                    target.target.materialization == lpm_linker::Materialization::CasBacked;
                let waiter_import_method = plan.package_import_method;
                if performed {
                    work_items.push((unpacked_size, target, Arc::clone(&operation)));
                }
                handles.push(WorkspaceLinkHandle {
                    operation,
                    performed,
                    target_instance_id,
                    detach_if_reused,
                    waiter_tightened,
                    force_full_detach,
                    project_scope_detach,
                    is_cas_backed,
                    waiter_import_method,
                    links_cancelled: Arc::clone(&self.links_cancelled),
                });
            }
        }
        if !work_items.is_empty() {
            let dispatched_at = std::time::Instant::now();
            if self.links_cancelled.load(Ordering::Acquire) {
                let err = SharedMaterializationError::from(LpmError::Internal(
                    "workspace link cancelled".to_string(),
                ));
                for (_, _, operation) in work_items {
                    operation.complete(Err(err.clone()));
                }
                return Ok(handles);
            }
            let workers_to_spawn = {
                let mut pool = self
                    .shared_link_pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.links_cancelled.load(Ordering::Acquire) {
                    let err = SharedMaterializationError::from(LpmError::Internal(
                        "workspace link cancelled".to_string(),
                    ));
                    for (_, _, operation) in work_items {
                        operation.complete(Err(err.clone()));
                    }
                    return Ok(handles);
                }
                for (unpacked_size, target, operation) in work_items {
                    let seq = pool.next_seq;
                    pool.next_seq = pool.next_seq.wrapping_add(1);
                    pool.queue.push(SharedLinkWorkItem {
                        plan: Arc::clone(&plan),
                        target,
                        store: Arc::clone(&store),
                        operation,
                        dispatched_at,
                        unpacked_size,
                        seq,
                    });
                }
                let queued_len = pool.queue.len();
                let total_work = pool.active_workers.saturating_add(queued_len);
                let max_workers =
                    super::concurrency::v2_cached_link_task_concurrency(total_work).min(total_work);
                let needed = queued_len.min(max_workers.saturating_sub(pool.active_workers));
                pool.active_workers += needed;
                needed
            };
            for _ in 0..workers_to_spawn {
                let shared_pool = Arc::clone(&self.shared_link_pool);
                let semaphore = Arc::clone(&self.v2_link_task_semaphore);
                let links_cancelled = Arc::clone(&self.links_cancelled);
                let worker_span =
                    tracing::debug_span!(target: "lpm_install_timeline", "v2_link_task");
                tokio::spawn(
                    async move {
                        struct ActiveWorkerGuard {
                            pool: Arc<StdMutex<SharedLinkPoolState>>,
                            released: bool,
                        }
                        impl Drop for ActiveWorkerGuard {
                            fn drop(&mut self) {
                                if !self.released {
                                    let mut pool = self
                                        .pool
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    pool.active_workers = pool.active_workers.saturating_sub(1);
                                }
                            }
                        }
                        let mut active_guard = ActiveWorkerGuard {
                            pool: Arc::clone(&shared_pool),
                            released: false,
                        };
                        let drain_and_release =
                            |guard: &mut ActiveWorkerGuard, err: SharedMaterializationError| {
                                let mut pool = shared_pool
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                while let Some(item) = pool.queue.pop() {
                                    item.operation.complete(Err(err.clone()));
                                }
                                if !guard.released {
                                    pool.active_workers = pool.active_workers.saturating_sub(1);
                                    guard.released = true;
                                }
                            };
                        if links_cancelled.load(Ordering::Acquire) {
                            drain_and_release(
                                &mut active_guard,
                                SharedMaterializationError::from(LpmError::Internal(
                                    "workspace link cancelled".to_string(),
                                )),
                            );
                            return;
                        }
                        tracing::event!(
                            name: "admission_start",
                            target: "lpm_install_timeline",
                            tracing::Level::DEBUG,
                            {}
                        );
                        let permit = match semaphore.acquire_owned().await {
                            Ok(permit) => permit,
                            Err(_) => {
                                drain_and_release(
                                    &mut active_guard,
                                    SharedMaterializationError::from(LpmError::Internal(
                                        "virtual-store link semaphore closed".to_string(),
                                    )),
                                );
                                return;
                            }
                        };
                        if links_cancelled.load(Ordering::Acquire) {
                            drop(permit);
                            drain_and_release(
                                &mut active_guard,
                                SharedMaterializationError::from(LpmError::Internal(
                                    "workspace link cancelled".to_string(),
                                )),
                            );
                            return;
                        }
                        let admitted = std::time::Instant::now();
                        tracing::event!(
                            name: "admission_end",
                            target: "lpm_install_timeline",
                            tracing::Level::DEBUG,
                            {}
                        );
                        let blocking_span = tracing::Span::current();
                        tracing::event!(
                            name: "enqueue",
                            target: "lpm_install_timeline",
                            tracing::Level::DEBUG,
                            {}
                        );
                        let pool_for_blocking = Arc::clone(&shared_pool);
                        let cancelled_for_blocking = Arc::clone(&links_cancelled);
                        let join_result = tokio::task::spawn_blocking(move || {
                            let _entered = blocking_span.enter();
                            tracing::event!(
                                name: "work_start",
                                target: "lpm_install_timeline",
                                tracing::Level::DEBUG,
                                {}
                            );
                            let worker_started = std::time::Instant::now();
                            let mut all_ok = true;
                            let mut is_first = true;
                            loop {
                                let next_item = {
                                    let mut pool = pool_for_blocking
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    if let Some(item) = pool.queue.pop() {
                                        Some(item)
                                    } else {
                                        pool.active_workers = pool.active_workers.saturating_sub(1);
                                        None
                                    }
                                };
                                let Some(item) = next_item else {
                                    break;
                                };
                                if cancelled_for_blocking.load(Ordering::Acquire) {
                                    let err = SharedMaterializationError::from(LpmError::Internal(
                                        "workspace link cancelled".to_string(),
                                    ));
                                    item.operation.complete(Err(err));
                                    all_ok = false;
                                    continue;
                                }
                                let started = std::time::Instant::now();
                                let waits = shared_link_waits(
                                    std::mem::take(&mut is_first),
                                    item.dispatched_at,
                                    admitted,
                                    worker_started,
                                    started,
                                );
                                struct CompleteOnPanicGuard(
                                    Option<Arc<RetainedOperation<LinkMaterialization>>>,
                                );
                                impl Drop for CompleteOnPanicGuard {
                                    fn drop(&mut self) {
                                        if let Some(op) = self.0.take() {
                                            op.complete(Err(SharedMaterializationError::from(
                                                LpmError::Internal(
                                                    "virtual-store link worker panicked"
                                                        .to_string(),
                                                ),
                                            )));
                                        }
                                    }
                                }
                                let mut panic_guard =
                                    CompleteOnPanicGuard(Some(Arc::clone(&item.operation)));
                                let result = lpm_linker::v2::link_v2_one_with_timings(
                                    &item.plan,
                                    &item.target,
                                    &item.store,
                                )
                                .map(|(materialized, freshly_populated, timings)| {
                                    let (
                                        materialized_import_method,
                                        copy_verified,
                                        full_detach_verified,
                                    ) = effective_materialized_import_method(
                                        &item.plan,
                                        &item.target,
                                        freshly_populated,
                                    );
                                    LinkMaterialization {
                                        materialized,
                                        freshly_populated,
                                        materialized_import_method,
                                        copy_verified,
                                        full_detach_verified,
                                        ms: started.elapsed().as_millis(),
                                        timings,
                                        waits,
                                    }
                                })
                                .map_err(SharedMaterializationError::from);
                                all_ok &= result.is_ok();
                                if let Some(op) = panic_guard.0.take() {
                                    op.complete(result);
                                }
                            }
                            tracing::event!(
                                name: "work_end",
                                target: "lpm_install_timeline",
                                tracing::Level::DEBUG,
                                success = all_ok
                            );
                        })
                        .await;
                        drop(permit);
                        if join_result.is_ok() {
                            active_guard.released = true;
                        } else if let Err(error) = join_result {
                            drain_and_release(
                                &mut active_guard,
                                SharedMaterializationError::from(LpmError::Internal(format!(
                                    "virtual-store link task panicked: {error}"
                                ))),
                            );
                        }
                    }
                    .instrument(worker_span),
                );
            }
        }
        Ok(handles)
    }

    /// Materialize a deduplicated union of virtual-store link entries across
    /// all selected workspace targets in a single LPT-ordered parallel pass.
    pub(super) async fn materialize_union_warm_links(
        &self,
        mut items: Vec<UnionWarmLinkWorkItem>,
        store: Arc<lpm_store::v2::Store>,
    ) -> Result<
        HashMap<(std::path::PathBuf, Arc<lpm_store::v2::GraphKey>), LinkMaterialization>,
        LpmError,
    > {
        if items.is_empty() {
            return Ok(HashMap::new());
        }
        // Largest-first (LPT) scheduling so heavy packages start at t=0.
        items.sort_by(|left, right| {
            right
                .unpacked_size
                .cmp(&left.unpacked_size)
                .then_with(|| left.graph_key.dir_name().cmp(right.graph_key.dir_name()))
        });
        for item in &items {
            if item.plan.is_shared_workspace_store {
                self.record_shared_fallback_entry(item.graph_key.dir_name(), &item.target);
            }
        }
        let worker_count = super::concurrency::v2_cached_link_task_concurrency(items.len())
            .min(items.len())
            .max(1);
        let work_queue = Arc::new(StdMutex::new(items.into_iter()));
        let cancel = Arc::new(AtomicBool::new(false));
        let links_cancelled = Arc::clone(&self.links_cancelled);
        let semaphore = Arc::clone(&self.v2_link_task_semaphore);
        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work_queue = Arc::clone(&work_queue);
            let cancel = Arc::clone(&cancel);
            let links_cancelled = Arc::clone(&links_cancelled);
            let semaphore = Arc::clone(&semaphore);
            let store = Arc::clone(&store);
            workers.push(async move {
                let _permit = semaphore.acquire_owned().await.map_err(|_| {
                    LpmError::Internal("virtual-store link semaphore closed".into())
                })?;
                tokio::task::spawn_blocking(move || {
                    let mut local = Vec::new();
                    loop {
                        if cancel.load(Ordering::Relaxed) || links_cancelled.load(Ordering::Acquire)
                        {
                            break;
                        }
                        let next = work_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .next();
                        let Some(item) = next else {
                            break;
                        };
                        let started = std::time::Instant::now();
                        match lpm_linker::v2::link_v2_one_with_timings(
                            &item.plan,
                            &item.target,
                            &store,
                        ) {
                            Ok((materialized, freshly_populated, timings)) => {
                                let (
                                    materialized_import_method,
                                    copy_verified,
                                    full_detach_verified,
                                ) = effective_materialized_import_method(
                                    &item.plan,
                                    &item.target,
                                    freshly_populated,
                                );
                                local.push((
                                    (item.plan.virtual_store_root.clone(), item.graph_key),
                                    LinkMaterialization {
                                        materialized,
                                        freshly_populated,
                                        materialized_import_method,
                                        copy_verified,
                                        full_detach_verified,
                                        ms: started.elapsed().as_millis(),
                                        timings,
                                        waits: super::timing::LinkTaskWaits::default(),
                                    },
                                ));
                            }
                            Err(error) => {
                                cancel.store(true, Ordering::Relaxed);
                                return Err(error);
                            }
                        }
                    }
                    Ok::<_, LpmError>(local)
                })
                .await
                .map_err(|error| {
                    LpmError::Internal(format!("virtual-store union link task panicked: {error}"))
                })?
            });
        }
        let batches = futures::future::join_all(workers).await;
        let mut results = HashMap::new();
        for batch in batches {
            for (key, mat) in batch? {
                results.insert(key, mat);
            }
        }
        Ok(results)
    }
}

pub(super) struct UnionWarmLinkWorkItem {
    pub(super) unpacked_size: u64,
    pub(super) plan: Arc<lpm_linker::v2::LinkPlanV2>,
    pub(super) target: Arc<lpm_linker::v2::V2Target>,
    pub(super) graph_key: Arc<lpm_store::v2::GraphKey>,
}

fn shared_link_waits(
    is_first: bool,
    dispatched_at: std::time::Instant,
    admitted: std::time::Instant,
    worker_started: std::time::Instant,
    started: std::time::Instant,
) -> super::timing::LinkTaskWaits {
    if is_first {
        super::timing::LinkTaskWaits {
            permit_ns: super::timing::nanos_between(dispatched_at, admitted),
            blocking_queue_ns: super::timing::nanos_between(
                admitted.max(dispatched_at),
                worker_started,
            ),
            batch_queue_ns: 0,
        }
    } else {
        super::timing::LinkTaskWaits {
            batch_queue_ns: super::timing::nanos_between(
                worker_started.max(dispatched_at),
                started,
            ),
            ..super::timing::LinkTaskWaits::default()
        }
    }
}

tokio::task_local! {
    static ACTIVE_COORDINATOR: Arc<WorkspaceMaterializationCoordinator>;
}

pub(super) async fn scope<F>(
    coordinator: Arc<WorkspaceMaterializationCoordinator>,
    future: F,
) -> F::Output
where
    F: Future,
{
    ACTIVE_COORDINATOR.scope(coordinator, future).await
}

pub fn current() -> Option<Arc<WorkspaceMaterializationCoordinator>> {
    ACTIVE_COORDINATOR.try_with(Arc::clone).ok()
}

pub fn cached_script_hash_with_phase_bodies(
    pkg_dir: &std::path::Path,
) -> Result<Option<lpm_security::script_hash::ScriptHashWithPhaseBodies>, LpmError> {
    if let Some(coordinator) = current() {
        return coordinator.cached_script_hash_with_phase_bodies(pkg_dir);
    }
    lpm_security::script_hash::try_compute_script_hash_with_phase_bodies(pkg_dir)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn shared(error: LpmError) -> [LpmError; 2] {
        let shared = SharedMaterializationError::from(error);
        [LpmError::from(shared.clone()), LpmError::from(shared)]
    }

    #[test]
    fn a_shared_message_error_reaches_every_importer_with_its_own_code() {
        for (error, code) in [
            (LpmError::Archive("path traversal".into()), "archive"),
            (
                LpmError::DependencySource("local source changed".into()),
                "dependency_source",
            ),
            (LpmError::Internal("task panicked".into()), "internal"),
            (LpmError::Lockfile("stale pin".into()), "lockfile"),
            (
                LpmError::ProjectFile("linked parent".into()),
                "project_file",
            ),
            (LpmError::Store("corrupt object".into()), "store"),
            (LpmError::Registry("bad payload".into()), "registry"),
        ] {
            let message = error.to_string();
            for importer in shared(error) {
                assert_eq!(importer.error_code(), code, "{importer}");
                assert_eq!(importer.to_string(), message);
            }
        }
    }

    #[test]
    fn a_shared_io_error_keeps_its_kind_and_message() {
        let error = LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "cannot write object",
        ));

        for importer in shared(error) {
            let LpmError::Io(inner) = &importer else {
                panic!("expected an io error, got {importer:?}");
            };
            assert_eq!(inner.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(importer.to_string(), "IO error: cannot write object");
        }
    }

    #[test]
    fn a_shared_integrity_mismatch_keeps_its_package_and_both_hashes() {
        let error = LpmError::IntegrityMismatch {
            subject: Some("lodash@4.17.21".into()),
            expected: "sha512-expected".into(),
            actual: "sha512-actual".into(),
        };

        for importer in shared(error) {
            assert!(
                matches!(
                    &importer,
                    LpmError::IntegrityMismatch { subject: Some(subject), expected, actual }
                        if subject == "lodash@4.17.21"
                            && expected == "sha512-expected"
                            && actual == "sha512-actual"
                ),
                "{importer:?}"
            );
        }
    }

    #[test]
    fn a_shared_json_error_and_a_cancelled_prompt_keep_their_codes() {
        let json = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        for importer in shared(LpmError::Json(json)) {
            assert_eq!(importer.error_code(), "json", "{importer}");
        }
        for importer in shared(LpmError::ExitCode(130)) {
            assert!(matches!(importer, LpmError::ExitCode(130)), "{importer:?}");
        }
    }

    #[test]
    fn workspace_materialization_coordinator_reuses_resource_pools() {
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_CONCURRENT_DOWNLOADS", Some("7".into())),
            ("LPM_FETCH_EXTRACT_PERMITS", Some("3".into())),
            ("LPM_V2_LINK_TASKS", Some("5".into())),
        ]);
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        assert_eq!(coordinator.fetch_semaphore.available_permits(), 7);
        assert_eq!(coordinator.download_concurrency(), 7);
        assert_eq!(
            coordinator
                .fetch_extract_limiter(true)
                .expect("virtual-store extraction limiter")
                .available_permits(),
            3,
        );
        assert_eq!(coordinator.v2_link_task_semaphore.available_permits(), 5);
    }

    #[test]
    fn workspace_materialization_coordinator_caps_link_pool_at_tokio_limit() {
        let _env = crate::test_env::ScopedEnv::update([(
            "LPM_V2_LINK_TASKS",
            Some(usize::MAX.to_string().into()),
        )]);
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        assert_eq!(
            coordinator.v2_link_task_semaphore.available_permits(),
            Semaphore::MAX_PERMITS,
        );
    }

    #[tokio::test]
    async fn single_flight_runs_one_operation_for_concurrent_same_key_requests() {
        let flight = SingleFlight::<&str, i32, Arc<str>>::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let first_calls = Arc::clone(&calls);
        let second_calls = Arc::clone(&calls);

        let (first, second) = tokio::join!(
            flight.run("shared", || async move {
                first_calls.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                Ok(7)
            }),
            flight.run("shared", || async move {
                second_calls.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                Ok(7)
            }),
        );

        let first = first.expect("first request should succeed");
        let second = second.expect("second request should succeed");
        assert_eq!(
            (
                first.value,
                second.value,
                usize::from(first.performed) + usize::from(second.performed),
                calls.load(Ordering::SeqCst),
            ),
            (7, 7, 1, 1),
        );
    }

    #[tokio::test]
    async fn single_flight_reuses_error_for_later_same_key_requests() {
        let flight = SingleFlight::<&str, (), Arc<str>>::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let first_calls = Arc::clone(&calls);
        let first = flight
            .run("shared", || async move {
                first_calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), Arc<str>>(Arc::from("materialization failed"))
            })
            .await;
        let second_calls = Arc::clone(&calls);
        let second = flight
            .run("shared", || async move {
                second_calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), Arc<str>>(Arc::from("materialization failed"))
            })
            .await;

        assert_eq!(
            (
                first.expect_err("first request should fail").as_ref(),
                second.expect_err("second request should fail").as_ref(),
                calls.load(Ordering::SeqCst),
            ),
            ("materialization failed", "materialization failed", 1),
        );
    }

    #[tokio::test]
    async fn single_flight_keeps_distinct_keys_isolated() {
        let flight = SingleFlight::<&str, (), Arc<str>>::default();
        let calls = Arc::new(AtomicUsize::new(0));

        for key in ["first", "second"] {
            let calls = Arc::clone(&calls);
            flight
                .run(key, || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .expect("distinct-key request should succeed");
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn fresh_workspace_validation_rechecks_object_after_population() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace-package");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"workspace-package","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let source_sri = lpm_store::compute_sri_hash(b"missing-object");
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let first = coordinator
            .validate_object(source_sri.clone(), Arc::clone(&store))
            .await
            .unwrap();
        coordinator
            .populate_local_source(source, source_sri.clone(), Arc::clone(&store))
            .await
            .unwrap();
        let after_population = coordinator
            .validate_object(source_sri, store)
            .await
            .unwrap();

        assert!(first.performed);
        assert!(first.value.reusable.is_none());
        assert!(after_population.performed);
        assert!(after_population.value.reusable.is_some());
    }

    #[tokio::test]
    async fn recursive_workspace_populates_a_shared_local_source_once() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace-package");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"workspace-package","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(source.join("index.js"), b"module.exports = 1;\n").unwrap();
        let source_sri = lpm_store::compute_sri_hash(b"shared-local-source");
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let (first, second) = tokio::join!(
            coordinator.populate_local_source(
                source.clone(),
                source_sri.clone(),
                Arc::clone(&store),
            ),
            coordinator.populate_local_source(source, source_sri, store),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        assert_eq!(
            usize::from(first.performed) + usize::from(second.performed),
            1
        );
        assert_eq!(first.value, second.value);
        assert!(first.value.object_dir.join("package.json").is_file());
    }

    #[tokio::test]
    async fn scripted_provider_source_bypasses_shared_population() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace-package");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"workspace-package","version":"1.0.0"}"#,
        )
        .unwrap();
        let source_sri = lpm_store::compute_sri_hash(b"unshared-local-source");
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let coordinator = WorkspaceMaterializationCoordinator::new(vec![source.clone()]);

        let (first, second) = tokio::join!(
            coordinator.populate_local_source(
                source.clone(),
                source_sri.clone(),
                Arc::clone(&store),
            ),
            coordinator.populate_local_source(source, source_sri, store),
        );

        assert_eq!(
            usize::from(first.unwrap().performed) + usize::from(second.unwrap().performed),
            2,
        );
    }

    #[tokio::test]
    async fn fresh_workspace_validation_reuses_positive_result_concurrently() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace-package");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"workspace-package","version":"1.0.0"}"#,
        )
        .unwrap();
        let source_sri = lpm_store::compute_sri_hash(b"shared-positive-object");
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        store
            .populate_object_from_local_source(&source, &source_sri)
            .unwrap();
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let (first, second) = tokio::join!(
            coordinator.validate_object(source_sri.clone(), Arc::clone(&store)),
            coordinator.validate_object(source_sri, store),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        assert_eq!(
            (
                first.value.reusable.is_some(),
                second.value.reusable.is_some(),
                usize::from(first.performed) + usize::from(second.performed),
            ),
            (true, true, 1),
        );
    }

    #[tokio::test]
    async fn union_validation_checks_the_published_object_set_once() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace-package");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"workspace-package","version":"1.0.0"}"#,
        )
        .unwrap();
        let first_sri = lpm_store::compute_sri_hash(b"first-union-object");
        let second_sri = lpm_store::compute_sri_hash(b"second-union-object");
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        store
            .populate_object_from_local_source(&source, &first_sri)
            .unwrap();
        store
            .populate_object_from_local_source(&source, &second_sri)
            .unwrap();
        let coordinator = Arc::new(WorkspaceMaterializationCoordinator::new(Vec::new()));
        coordinator.publish_union_object_candidates([first_sri.clone(), second_sri.clone()]);
        coordinator.start_union_object_validation(Arc::clone(&store));
        let first_request = [first_sri.as_str()];
        let second_request = [second_sri.as_str()];

        let (first, second) = tokio::join!(
            coordinator.validate_objects(&first_request, Arc::clone(&store)),
            coordinator.validate_objects(&second_request, store),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        assert_eq!(first.performed_count + second.performed_count, 2);
        assert_eq!(first.performed_hit_count + second.performed_hit_count, 2);
        assert!(first.reusable(&first_sri).is_some());
        assert!(second.reusable(&second_sri).is_some());
    }

    #[tokio::test]
    async fn link_materialization_coalesces_different_source_integrities_for_one_destination() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let source = temp.path().join("source");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"shared","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let first_sri = lpm_store::compute_sri_hash(b"first-source-identity");
        let second_sri = lpm_store::compute_sri_hash(b"second-source-identity");
        store
            .populate_object_from_local_source(&source, &first_sri)
            .unwrap();
        store
            .populate_object_from_local_source(&source, &second_sri)
            .unwrap();
        let first_target = lpm_linker::v2::V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                "shared",
                "1.0.0",
                "registry+npm",
                "first-source-identity",
            ),
            target: Arc::new(lpm_linker::LinkTarget {
                name: "shared".to_string(),
                version: "1.0.0".to_string(),
                store_path: std::path::PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct: true,
                root_link_names: None,
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: first_sri,
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        };
        let mut second_target = first_target.clone();
        second_target.source_sri = second_sri;
        let plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &project,
                vec![first_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let (first, second) = tokio::join!(
            coordinator.materialize_link(
                Arc::clone(&plan),
                Arc::new(first_target),
                Arc::clone(&store),
            ),
            coordinator.materialize_link(plan, Arc::new(second_target), store),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        assert_eq!(
            usize::from(first.performed) + usize::from(second.performed),
            1
        );
        assert_eq!(
            first.value.materialized.destination,
            second.value.materialized.destination
        );
    }

    #[tokio::test]
    async fn a_link_joined_from_another_dispatch_reports_no_waits_of_its_own() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let source = temp.path().join("source");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"joined","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let sri = lpm_store::compute_sri_hash(b"joined-source-identity");
        store
            .populate_object_from_local_source(&source, &sri)
            .unwrap();
        let target = Arc::new(lpm_linker::v2::V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                "joined",
                "1.0.0",
                "registry+npm",
                "joined-source-identity",
            ),
            target: Arc::new(lpm_linker::LinkTarget {
                name: "joined".to_string(),
                version: "1.0.0".to_string(),
                store_path: std::path::PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct: true,
                root_link_names: None,
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: sri,
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        });
        let plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &project,
                vec![(*target).clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let first = super::super::concurrency::V2LinkHandle::Workspace(
            coordinator
                .dispatch_link(Arc::clone(&plan), Arc::clone(&target), Arc::clone(&store))
                .unwrap(),
        );
        let second = super::super::concurrency::V2LinkHandle::Workspace(
            coordinator.dispatch_link(plan, target, store).unwrap(),
        );
        let first = first.wait().await.unwrap();
        let second = second.wait().await.unwrap();

        assert!(!first.joined && first.freshly_populated);
        assert!(second.joined && !second.freshly_populated);
        assert_eq!(second.ms, 0);
        assert_eq!(
            (
                second.waits.permit_ns,
                second.waits.blocking_queue_ns,
                second.waits.batch_queue_ns,
                second.timings.populate_ns,
            ),
            (0, 0, 0, 0),
            "the dispatch that performed the link reports its waits; the joined one reports none"
        );
        assert!(first.timings.populate_ns > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_batched_link_reports_its_workers_permit_wait_as_a_permit_wait() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let mut targets = Vec::new();
        for name in ["batch-a", "batch-b"] {
            let source = temp.path().join(name);
            std::fs::create_dir_all(&source).unwrap();
            std::fs::write(
                source.join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
            let sri = lpm_store::compute_sri_hash(name.as_bytes());
            store
                .populate_object_from_local_source(&source, &sri)
                .unwrap();
            targets.push(Arc::new(lpm_linker::v2::V2Target {
                instance_id: lpm_common::PackageInstanceId::derive(
                    name,
                    "1.0.0",
                    "registry+npm",
                    name,
                ),
                target: Arc::new(lpm_linker::LinkTarget {
                    name: name.to_string(),
                    version: "1.0.0".to_string(),
                    store_path: std::path::PathBuf::new(),
                    dependencies: Vec::new(),
                    aliases: HashMap::new(),
                    is_direct: true,
                    root_link_names: None,
                    wrapper_id: None,
                    materialization: lpm_linker::Materialization::CasBacked,
                    peers: Vec::new(),
                    patch_fingerprint: None,
                }),
                dependency_targets: HashMap::new(),
                peer_targets: HashMap::new(),
                source_sri: sri,
                runtime_abi: None,
                script_scope: None,
                project_scope: None,
                project_scope_writes_beside_only: false,
                verified_object_integrity: None,
                fresh_object: None,
                warm_object_hints: None,
            }));
        }
        std::fs::create_dir_all(&project).unwrap();
        let plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &project,
                targets.iter().map(|target| (**target).clone()).collect(),
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());
        let semaphore = Arc::clone(&coordinator.v2_link_task_semaphore);
        let total_permits = u32::try_from(semaphore.available_permits()).unwrap();
        let held_rest = semaphore
            .clone()
            .acquire_many_owned(total_permits.saturating_sub(1))
            .await
            .unwrap();
        let held_one = semaphore.clone().acquire_owned().await.unwrap();

        let handles = coordinator
            .dispatch_links_batched(
                plan,
                targets.into_iter().map(|target| (None, target)).collect(),
                store,
            )
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        drop(held_one);
        let mut results = Vec::new();
        for handle in handles {
            results.push(
                super::super::concurrency::V2LinkHandle::Workspace(handle)
                    .wait()
                    .await
                    .unwrap(),
            );
        }
        drop(held_rest);

        let first_entries: Vec<_> = results
            .iter()
            .filter(|result| result.waits.permit_ns > 0)
            .collect();
        let later_entries: Vec<_> = results
            .iter()
            .filter(|result| result.waits.permit_ns == 0)
            .collect();
        assert_eq!(
            first_entries.len(),
            1,
            "the single admitted worker's permit wait belongs to its first entry"
        );
        assert_eq!(
            later_entries.len(),
            1,
            "the remaining entry should be drained as a later entry on the same worker"
        );
        for result in &first_entries {
            assert!(
                result.waits.permit_ns >= 100_000_000,
                "the permit wait covers the time the permits were held: {} ns",
                result.waits.permit_ns
            );
            assert_eq!(result.waits.batch_queue_ns, 0);
        }
        for result in &later_entries {
            assert!(
                result.waits.batch_queue_ns < 100_000_000,
                "a later entry's batch wait excludes its worker's permit wait: {} ns",
                result.waits.batch_queue_ns
            );
        }
    }

    #[test]
    fn shared_link_waits_attributes_batch_and_blocking_wait_across_dispatch_orderings() {
        let t0 = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;

        let admitted = t0 + ms(120);
        let worker_started = t0 + ms(135);
        let started_later = t0 + ms(150);

        // First entry dispatched before admission gets permit + blocking-queue wait.
        let first_before = shared_link_waits(true, t0, admitted, worker_started, worker_started);
        assert_eq!(first_before.permit_ns, 120_000_000);
        assert_eq!(first_before.blocking_queue_ns, 15_000_000);
        assert_eq!(first_before.batch_queue_ns, 0);

        // First entry dispatched after admission only counts blocking-queue wait from dispatch.
        let first_after_admit =
            shared_link_waits(true, t0 + ms(125), admitted, worker_started, worker_started);
        assert_eq!(first_after_admit.permit_ns, 0);
        assert_eq!(first_after_admit.blocking_queue_ns, 10_000_000);
        assert_eq!(first_after_admit.batch_queue_ns, 0);

        // Later entry dispatched before worker_started measures batch wait from worker_started,
        // excluding the worker's permit and blocking-queue wait.
        let later_dispatched_before_worker =
            shared_link_waits(false, t0, admitted, worker_started, started_later);
        assert_eq!(later_dispatched_before_worker.permit_ns, 0);
        assert_eq!(later_dispatched_before_worker.blocking_queue_ns, 0);
        assert_eq!(later_dispatched_before_worker.batch_queue_ns, 15_000_000);

        // Later entry dispatched after worker_started measures batch wait from its own dispatch,
        // excluding work the worker ran before this entry existed.
        let later_dispatched_after_worker =
            shared_link_waits(false, t0 + ms(142), admitted, worker_started, started_later);
        assert_eq!(later_dispatched_after_worker.permit_ns, 0);
        assert_eq!(later_dispatched_after_worker.blocking_queue_ns, 0);
        assert_eq!(later_dispatched_after_worker.batch_queue_ns, 8_000_000);
    }

    #[tokio::test]
    async fn link_materialization_shares_identical_direct_and_transitive_graph_contexts() {
        let temp = tempfile::tempdir().unwrap();
        let ws_root = temp.path().join("workspace");
        let direct_project = ws_root.join("packages/direct-project");
        let transitive_project = ws_root.join("packages/transitive-project");
        let source = temp.path().join("source");
        std::fs::create_dir_all(ws_root.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(&direct_project).unwrap();
        std::fs::create_dir_all(&transitive_project).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            br#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            direct_project.join("package.json"),
            br#"{"name":"direct-project","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            transitive_project.join("package.json"),
            br#"{"name":"transitive-project","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"shared","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let source_sri = lpm_store::compute_sri_hash(b"shared-source-identity");
        store
            .populate_object_from_local_source(&source, &source_sri)
            .unwrap();
        let direct_target = lpm_linker::v2::V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                "shared",
                "1.0.0",
                "registry+npm",
                "direct-context",
            ),
            target: Arc::new(lpm_linker::LinkTarget {
                name: "shared".to_string(),
                version: "1.0.0".to_string(),
                store_path: std::path::PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct: true,
                root_link_names: Some(vec!["shared".to_string()]),
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri,
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        };
        let mut transitive_target = direct_target.clone();
        let transitive_link_target = Arc::make_mut(&mut transitive_target.target);
        transitive_link_target.is_direct = false;
        transitive_link_target.root_link_names = Some(Vec::new());
        let direct_plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &direct_project,
                vec![direct_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let transitive_plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &transitive_project,
                vec![transitive_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let (direct, transitive) = tokio::join!(
            coordinator.materialize_link(direct_plan, Arc::new(direct_target), Arc::clone(&store)),
            coordinator.materialize_link(transitive_plan, Arc::new(transitive_target), store),
        );
        let direct = direct.unwrap();
        let transitive = transitive.unwrap();

        assert!(direct.performed ^ transitive.performed);
        assert_eq!(
            direct.value.materialized.destination,
            transitive.value.materialized.destination
        );
    }

    #[tokio::test]
    async fn spawned_workspace_dispatches_keep_the_coordinator() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let source = temp.path().join("source");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"shared","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let first_sri = lpm_store::compute_sri_hash(b"first-spawned-source");
        let second_sri = lpm_store::compute_sri_hash(b"second-spawned-source");
        store
            .populate_object_from_local_source(&source, &first_sri)
            .unwrap();
        store
            .populate_object_from_local_source(&source, &second_sri)
            .unwrap();
        let first_target = lpm_linker::v2::V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                "shared",
                "1.0.0",
                "registry+npm",
                "first-spawned-source",
            ),
            target: Arc::new(lpm_linker::LinkTarget {
                name: "shared".to_string(),
                version: "1.0.0".to_string(),
                store_path: std::path::PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct: true,
                root_link_names: None,
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: first_sri,
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        };
        let mut second_target = first_target.clone();
        second_target.source_sri = second_sri;
        let plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &project,
                vec![first_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = Arc::new(WorkspaceMaterializationCoordinator::new(Vec::new()));
        let semaphore = coordinator.v2_link_task_semaphore();

        let (first, second) = scope(Arc::clone(&coordinator), async move {
            let dispatch_coordinator = current();
            tokio::join!(
                tokio::spawn({
                    let plan = Arc::clone(&plan);
                    let store = Arc::clone(&store);
                    let semaphore = Arc::clone(&semaphore);
                    let dispatch_coordinator = dispatch_coordinator.clone();
                    async move {
                        super::super::spawn_v2_link_task(
                            plan,
                            Arc::new(first_target),
                            store,
                            semaphore,
                            dispatch_coordinator,
                        )
                    }
                }),
                tokio::spawn(async move {
                    super::super::spawn_v2_link_task(
                        plan,
                        Arc::new(second_target),
                        store,
                        semaphore,
                        dispatch_coordinator,
                    )
                }),
            )
        })
        .await;
        let first = first.unwrap().unwrap();
        let second = second.unwrap().unwrap();

        assert_eq!(
            usize::from(first.dispatched()) + usize::from(second.dispatched()),
            1
        );
        first.wait().await.unwrap();
        second.wait().await.unwrap();
    }

    #[tokio::test]
    async fn deduplicated_workspace_link_returns_each_requesters_instance_id() {
        let temp = tempfile::tempdir().unwrap();
        let ws_root = temp.path().join("workspace");
        let first_project = ws_root.join("packages/member-a");
        let second_project = ws_root.join("packages/member-b");
        let source = temp.path().join("source");
        std::fs::create_dir_all(ws_root.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(&first_project).unwrap();
        std::fs::create_dir_all(&second_project).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            br#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            first_project.join("package.json"),
            br#"{"name":"member-a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            second_project.join("package.json"),
            br#"{"name":"member-b","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"ms","version":"2.1.3"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let sri = lpm_store::compute_sri_hash(b"ms-2.1.3-tarball");
        store
            .populate_object_from_local_source(&source, &sri)
            .unwrap();

        let first_id = lpm_common::PackageInstanceId::derive(
            "ms",
            "2.1.3",
            "registry+npm",
            "member-a/debug@3",
        );
        let second_id = lpm_common::PackageInstanceId::derive(
            "ms",
            "2.1.3",
            "registry+npm",
            "member-b/debug@4",
        );
        assert_ne!(first_id, second_id);

        let mk_target = |instance_id| lpm_linker::v2::V2Target {
            instance_id,
            target: Arc::new(lpm_linker::LinkTarget {
                name: "ms".to_string(),
                version: "2.1.3".to_string(),
                store_path: std::path::PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct: false,
                root_link_names: None,
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: sri.clone(),
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        };
        let first_target = mk_target(first_id);
        let second_target = mk_target(second_id);
        let first_plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &first_project,
                vec![first_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let second_plan = Arc::new(
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context(
                &second_project,
                vec![second_target.clone()],
                &store,
                lpm_linker::LinkerMode::Isolated,
            )
            .unwrap(),
        );
        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());

        let first = coordinator
            .materialize_link(first_plan, Arc::new(first_target), Arc::clone(&store))
            .await
            .unwrap();
        let second = coordinator
            .materialize_link(second_plan, Arc::new(second_target), store)
            .await
            .unwrap();

        assert!(first.performed);
        assert!(!second.performed);
        assert_eq!(first.value.materialized.instance_id, Some(first_id));
        assert_eq!(
            second.value.materialized.instance_id,
            Some(second_id),
            "deduplicated link consumer must receive its own PackageInstanceId"
        );
        assert_eq!(
            first.value.materialized.destination,
            second.value.materialized.destination
        );
    }

    #[tokio::test]
    async fn warm_v2_source_validation_runs_inline_and_clamps_concurrency_to_cpus() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("pkg");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            br#"{"name":"inline-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        let store = Arc::new(lpm_store::v2::Store::at(temp.path().join("store")));
        let sri_a = lpm_store::compute_sri_hash(b"inline-a");
        let sri_b = lpm_store::compute_sri_hash(b"inline-b");
        store
            .populate_object_from_local_source(&source, &sri_a)
            .unwrap();
        store
            .populate_object_from_local_source(&source, &sri_b)
            .unwrap();

        let coordinator = WorkspaceMaterializationCoordinator::new(Vec::new());
        assert!(
            coordinator.object_validation_concurrency(100)
                <= lpm_common::resources::effective_cpu_count()
                    .clamp(1, super::super::concurrency::V2_CACHE_CHECK_MAX_CONCURRENCY,)
        );
        let snapshot = coordinator
            .validate_objects(&[sri_a.as_str(), sri_b.as_str()], store)
            .await
            .unwrap();
        assert_eq!(snapshot.performed_count, 2);
        assert_eq!(snapshot.performed_hit_count, 2);
        assert_eq!(snapshot.concurrency, 1);
    }

    #[tokio::test]
    async fn cached_blocked_set_meta_coalesces_identical_and_overlapping_version_requests() {
        let coordinator = Arc::new(WorkspaceMaterializationCoordinator::new(Vec::new()));
        let loads = Arc::new(AtomicUsize::new(0));
        let loaded_versions = Arc::new(StdMutex::new(Vec::<Vec<String>>::new()));
        let make_load = |loads: Arc<AtomicUsize>,
                         loaded_versions: Arc<StdMutex<Vec<Vec<String>>>>| {
            move |versions: Vec<String>| async move {
                loads.fetch_add(1, Ordering::SeqCst);
                loaded_versions.lock().unwrap().push(versions.clone());
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                let mut meta = lpm_registry::types::BlockedSetPackageMeta::default();
                for version in versions {
                    meta.time
                        .insert(version, "2026-01-01T00:00:00Z".to_string());
                }
                Some(meta)
            }
        };
        let (a, b) = tokio::join!(
            coordinator.cached_blocked_set_meta(
                "esbuild",
                false,
                &["1.0.0"],
                make_load(Arc::clone(&loads), Arc::clone(&loaded_versions))
            ),
            coordinator.cached_blocked_set_meta(
                "esbuild",
                false,
                &["1.0.0", "1.0.0"],
                make_load(Arc::clone(&loads), Arc::clone(&loaded_versions))
            ),
        );
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        let a = a.expect("first caller receives meta");
        let b = b.expect("second caller receives meta");
        assert_eq!(
            a.time.get("1.0.0").map(String::as_str),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            b.time.get("1.0.0").map(String::as_str),
            Some("2026-01-01T00:00:00Z")
        );

        // An overlapping subset request only loads the uncached version.
        let c = coordinator
            .cached_blocked_set_meta(
                "esbuild",
                false,
                &["1.0.0", "2.0.0"],
                make_load(Arc::clone(&loads), Arc::clone(&loaded_versions)),
            )
            .await
            .expect("overlapping caller receives combined meta");
        assert_eq!(loads.load(Ordering::SeqCst), 2);
        assert_eq!(
            *loaded_versions.lock().unwrap(),
            vec![vec!["1.0.0".to_string()], vec!["2.0.0".to_string()]]
        );
        assert_eq!(
            c.time.get("1.0.0").map(String::as_str),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            c.time.get("2.0.0").map(String::as_str),
            Some("2026-01-01T00:00:00Z")
        );
    }

    #[tokio::test]
    async fn single_flight_copy_waiters_upgrade_in_place_at_most_once_without_swapping_final_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store_file = tmp.path().join("store-index.js");
        std::fs::write(&store_file, b"module.exports = 'from-store';\n").unwrap();

        let final_dir = tmp.path().join("vstore/pkg@1.0.0+abc");
        let pkg_dir = final_dir.join("node_modules/pkg");
        std::fs::create_dir_all(pkg_dir.join("dist")).unwrap();
        let live_index = pkg_dir.join("index.js");
        // Seed as a hardlink to `store_file` so we verify hardlink/reflink detachment.
        std::fs::hard_link(&store_file, &live_index).unwrap();
        std::fs::write(pkg_dir.join(".lpm-built"), b"built\n").unwrap();
        std::fs::write(pkg_dir.join("dist/generated.js"), b"export const ok = 1;\n").unwrap();

        #[cfg(unix)]
        let final_dir_ino_before = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(&final_dir).unwrap().ino()
        };
        #[cfg(unix)]
        let store_ino = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(&store_file).unwrap().ino()
        };

        let op = Arc::new(RetainedOperation::<LinkMaterialization>::default());
        op.complete(Ok(LinkMaterialization {
            materialized: lpm_linker::MaterializedPackage {
                instance_id: None,
                name: "pkg".to_string(),
                version: "1.0.0".to_string(),
                analysis_source: None,
                destination: pkg_dir.clone(),
            },
            freshly_populated: true,
            materialized_import_method: lpm_common::PackageImportMethod::Auto,
            copy_verified: false,
            full_detach_verified: false,
            ms: 0,
            timings: lpm_store::v2::LinkEntryTimings::default(),
            waits: crate::install::LinkTaskWaits::default(),
        }));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let upgraded_count = Arc::new(AtomicUsize::new(0));

        // 5 concurrent `Copy` waiters share the single-flight operation; the
        // in-place copy upgrade must execute at most once.
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let op = Arc::clone(&op);
            let pkg_dir = pkg_dir.clone();
            let cancelled = Arc::clone(&cancelled);
            let upgraded_count = Arc::clone(&upgraded_count);
            tasks.push(tokio::task::spawn_blocking(move || {
                let did_upgrade = op
                    .ensure_upgraded_in_place(
                        &pkg_dir,
                        lpm_common::PackageImportMethod::Copy,
                        true,
                        true,
                        false,
                        true,
                        &cancelled,
                    )
                    .unwrap();
                if did_upgrade {
                    upgraded_count.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            upgraded_count.load(Ordering::SeqCst),
            1,
            "multiple concurrent Copy waiters must upgrade the package in place at most once"
        );
        assert_eq!(
            op.current_import_method(),
            Some(lpm_common::PackageImportMethod::Copy),
            "operation method must be upgraded to Copy for subsequent waiters"
        );
        // Build markers and generated outputs survive intact.
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join(".lpm-built")).unwrap(),
            "built\n"
        );
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join("dist/generated.js")).unwrap(),
            "export const ok = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(&live_index).unwrap(),
            "module.exports = 'from-store';\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            assert_eq!(
                std::fs::symlink_metadata(&final_dir).unwrap().ino(),
                final_dir_ino_before,
                "final_dir must never be removed or directory-swapped during Copy upgrade"
            );
            let live_meta = std::fs::symlink_metadata(&live_index).unwrap();
            assert_eq!(live_meta.nlink(), 1);
            assert_ne!(live_meta.ino(), store_ino);
            assert_ne!(live_meta.permissions().mode() & 0o200, 0);
        }

        // Also verify `Clone` winner -> `Copy` waiter upgrades once and never swaps `final_dir`.
        let op_clone = Arc::new(RetainedOperation::<LinkMaterialization>::default());
        op_clone.complete(Ok(LinkMaterialization {
            materialized: lpm_linker::MaterializedPackage {
                instance_id: None,
                name: "pkg".to_string(),
                version: "1.0.0".to_string(),
                analysis_source: None,
                destination: pkg_dir.clone(),
            },
            freshly_populated: true,
            materialized_import_method: lpm_common::PackageImportMethod::Clone,
            copy_verified: false,
            full_detach_verified: true,
            ms: 0,
            timings: lpm_store::v2::LinkEntryTimings::default(),
            waits: crate::install::LinkTaskWaits::default(),
        }));
        assert!(
            op_clone
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Copy,
                    false,
                    true,
                    false,
                    false,
                    &cancelled,
                )
                .unwrap()
        );
        assert!(
            !op_clone
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Copy,
                    false,
                    true,
                    false,
                    false,
                    &cancelled,
                )
                .unwrap(),
            "second Copy waiter after Clone->Copy upgrade must be a no-op"
        );
        assert_eq!(
            op_clone.current_import_method(),
            Some(lpm_common::PackageImportMethod::Copy)
        );

        // Verify steady-state warm `Copy + Copy` (neither tightened) performs
        // zero rewrites (inode stays unchanged), while a tightened `Copy` waiter
        // after that unverified warm reuse still upgrades in place once.
        #[cfg(unix)]
        let live_index_ino_before_steady = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(&live_index).unwrap().ino()
        };
        let op_steady_copy = Arc::new(RetainedOperation::<LinkMaterialization>::default());
        op_steady_copy.complete(Ok(LinkMaterialization {
            materialized: lpm_linker::MaterializedPackage {
                instance_id: None,
                name: "pkg".to_string(),
                version: "1.0.0".to_string(),
                analysis_source: None,
                destination: pkg_dir.clone(),
            },
            freshly_populated: false,
            materialized_import_method: lpm_common::PackageImportMethod::Copy,
            copy_verified: false,
            full_detach_verified: false,
            ms: 0,
            timings: lpm_store::v2::LinkEntryTimings::default(),
            waits: crate::install::LinkTaskWaits::default(),
        }));
        assert!(
            !op_steady_copy
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Copy,
                    false,
                    true,
                    false,
                    false,
                    &cancelled,
                )
                .unwrap(),
            "non-tightened steady-state Copy waiter after warm Copy reuse must skip rewriting files"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::symlink_metadata(&live_index).unwrap().ino(),
                live_index_ino_before_steady,
                "steady-state Copy + Copy warm reuse must leave file inodes untouched"
            );
        }
        assert!(
            op_steady_copy
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Copy,
                    true,
                    true,
                    false,
                    true,
                    &cancelled,
                )
                .unwrap(),
            "tightened Copy waiter after unverified warm Copy reuse must upgrade in place once"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                std::fs::symlink_metadata(&live_index).unwrap().ino(),
                live_index_ino_before_steady,
                "tightened Copy waiter must replace file inode via independent copy"
            );
        }
        assert!(
            !op_steady_copy
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Copy,
                    true,
                    true,
                    false,
                    true,
                    &cancelled,
                )
                .unwrap(),
            "second tightened Copy waiter after copy_verified becomes true must be a no-op"
        );

        // Verify a reused entry with `full_detach_verified == false` still runs a
        // full detach walk once for a `force_full_detach` waiter (then marks verified).
        let op_unverified = Arc::new(RetainedOperation::<LinkMaterialization>::default());
        op_unverified.complete(Ok(LinkMaterialization {
            materialized: lpm_linker::MaterializedPackage {
                instance_id: None,
                name: "pkg".to_string(),
                version: "1.0.0".to_string(),
                analysis_source: None,
                destination: pkg_dir.clone(),
            },
            freshly_populated: false,
            materialized_import_method: lpm_common::PackageImportMethod::Clone,
            copy_verified: false,
            full_detach_verified: false,
            ms: 0,
            timings: lpm_store::v2::LinkEntryTimings::default(),
            waits: crate::install::LinkTaskWaits::default(),
        }));
        assert!(
            !op_unverified
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Clone,
                    false,
                    true,
                    false,
                    false,
                    &cancelled,
                )
                .unwrap(),
            "steady-state non-tightened Clone waiter after warm Clone reuse must stay O(1)"
        );
        assert!(
            op_unverified
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Clone,
                    true,
                    true,
                    false,
                    true,
                    &cancelled,
                )
                .unwrap(),
            "force_full_detach waiter on an unverified reuse must run full detach walk once"
        );
        assert!(
            !op_unverified
                .ensure_upgraded_in_place(
                    &pkg_dir,
                    lpm_common::PackageImportMethod::Clone,
                    true,
                    true,
                    false,
                    true,
                    &cancelled,
                )
                .unwrap(),
            "subsequent force_full_detach waiter after verification must be a no-op"
        );
    }
}
